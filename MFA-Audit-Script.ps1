#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Users

param(
    [int]$BatchSize = 200,
    [int]$SignInDays = 7,
    [switch]$SkipAuthMethods = $false,
    [string]$DebugUser = ""
)

$startTime = Get-Date
Write-Host "Starting optimized MFA audit..." -ForegroundColor Cyan

# Enhanced module loading with error handling
$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Identity.SignIns', 
    'Microsoft.Graph.Users'
)

foreach ($module in $requiredModules) {
    try {
        if (-not (Get-Module $module)) {
            Write-Host "Loading module: $module" -ForegroundColor Yellow
            Import-Module $module -Force -ErrorAction Stop
            Write-Host "  Successfully loaded $module" -ForegroundColor Green
        }
    }
    catch {
        Write-Host "  ERROR: Failed to load module $module" -ForegroundColor Red
        Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
        
        # Try to install if not available
        Write-Host "  Attempting to install $module..." -ForegroundColor Yellow
        try {
            Install-Module $module -Force -AllowClobber -Scope CurrentUser
            Import-Module $module -Force
            Write-Host "  Successfully installed and loaded $module" -ForegroundColor Green
        }
        catch {
            Write-Host "  CRITICAL: Cannot install $module. Please run: Install-Module $module -Force" -ForegroundColor Red
            exit 1
        }
    }
}

# Connect with minimal scopes
Write-Host "Connecting to Graph..." -ForegroundColor Green
try {
    Connect-MgGraph -Scopes @("Policy.Read.All", "Directory.Read.All", "AuditLog.Read.All") -NoWelcome
    Write-Host "  Successfully connected to Microsoft Graph" -ForegroundColor Green
}
catch {
    Write-Host "  ERROR: Failed to connect to Microsoft Graph" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# Get policies first (smallest dataset)
Write-Host "Getting CA policies..." -ForegroundColor Green
try {
    $allPolicies = Get-MgIdentityConditionalAccessPolicy -All
    $mfaPolicies = $allPolicies.Where({
        $_.State -eq "enabled" -and
        ($_.GrantControls.BuiltInControls -contains "mfa" -or 
         $_.GrantControls.BuiltInControls -contains "strongAuthentication")
    })
    Write-Host "Found $($mfaPolicies.Count) MFA policies" -ForegroundColor Yellow
}
catch {
    Write-Host "  ERROR: Failed to retrieve Conditional Access policies" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  This may be due to insufficient permissions. Required: Policy.Read.All" -ForegroundColor Yellow
    exit 1
}

# Get active users and filter out test accounts
Write-Host "Getting active users..." -ForegroundColor Green
try {
    $allActiveUsers = Get-MgUser -All -Filter "accountEnabled eq true" `
        -Property "Id,UserPrincipalName,DisplayName" `
        -ConsistencyLevel eventual

    # Filter out test users including test.agent#### pattern
    $activeUsers = $allActiveUsers | Where-Object {
        ($_.UserPrincipalName -notmatch '(?i)(test|test\.agent\d+)') -and
        ($_.DisplayName -notmatch '(?i)(test|test\.agent\d+)')
    }
    Write-Host "Filtered to $($activeUsers.Count) non-test users (from $($allActiveUsers.Count) total active users)" -ForegroundColor Yellow
}
catch {
    Write-Host "  ERROR: Failed to retrieve users" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  This may be due to insufficient permissions. Required: Directory.Read.All" -ForegroundColor Yellow
    exit 1
}

# Pre-build policy lookup tables for speed
Write-Host "Building policy lookup tables..." -ForegroundColor Green
$policyLookup = @{}
foreach ($policy in $mfaPolicies) {
    $policyLookup[$policy.Id] = @{
        Name = $policy.DisplayName
        IncludeUsers = $policy.Conditions.Users.IncludeUsers
        ExcludeUsers = $policy.Conditions.Users.ExcludeUsers
        IncludeGroups = $policy.Conditions.Users.IncludeGroups
        ExcludeGroups = $policy.Conditions.Users.ExcludeGroups
        HasAllUsers = $policy.Conditions.Users.IncludeUsers -contains "All"
    }
}

# Fast MFA coverage check using hashtables
function Test-FastMfaCoverage {
    param($UserId, $UserGroups, $PolicyLookup)
    
    $coveringPolicies = @()
    
    foreach ($policyId in $PolicyLookup.Keys) {
        $policy = $PolicyLookup[$policyId]
        
        # Quick all-users check
        if ($policy.HasAllUsers) {
            if ($policy.ExcludeUsers -notcontains $UserId) {
                $coveringPolicies += $policy.Name
                continue
            }
        }
        
        # Direct user inclusion
        if ($policy.IncludeUsers -contains $UserId -and $policy.ExcludeUsers -notcontains $UserId) {
            $coveringPolicies += $policy.Name
            continue
        }
        
        # Group-based inclusion
        if ($UserGroups.Count -gt 0 -and $policy.IncludeGroups) {
            $isIncludedByGroup = $false
            $isExcludedByGroup = $false
            
            foreach ($groupId in $policy.IncludeGroups) {
                if ($UserGroups -contains $groupId) {
                    $isIncludedByGroup = $true
                    break
                }
            }
            
            if ($isIncludedByGroup -and $policy.ExcludeGroups) {
                foreach ($groupId in $policy.ExcludeGroups) {
                    if ($UserGroups -contains $groupId) {
                        $isExcludedByGroup = $true
                        break
                    }
                }
            }
            
            if ($isIncludedByGroup -and -not $isExcludedByGroup) {
                $coveringPolicies += $policy.Name
            }
        }
    }
    
    return @{
        IsCovered = $coveringPolicies.Count -gt 0
        PolicyNames = $coveringPolicies -join "; "
        Count = $coveringPolicies.Count
    }
}

# Enhanced MFA detection function
function Test-IsMfaSignIn {
    param($SignIn, $IsDebug = $false)
    
    $mfaIndicators = @()
    
    # Check 1: Direct authentication requirement
    if ($SignIn.AuthenticationRequirement -and $SignIn.AuthenticationRequirement -match "(?i)multiFactorAuthentication") {
        $mfaIndicators += "AuthReq:MFA"
    }
    
    # Check 2: MFA result success
    if ($SignIn.MultifactorAuthenticationResult -and $SignIn.MultifactorAuthenticationResult -match "(?i)success") {
        $mfaIndicators += "MFAResult:Success"
    }
    
    # Check 3: Authentication methods used (expanded)
    if ($SignIn.AuthenticationMethodsUsed) {
        $methodsString = $SignIn.AuthenticationMethodsUsed -join ","
        if ($methodsString -match "(?i)(mfa|phone|fido|authenticator|sms|windowshello|oath|totp|push|biometric)") {
            $mfaIndicators += "AuthMethods:$methodsString"
        }
    }
    
    # Check 4: Authentication details (comprehensive)
    if ($SignIn.AuthenticationDetails) {
        foreach ($detail in $SignIn.AuthenticationDetails) {
            # Check result details
            if ($detail.authenticationStepResultDetail -and 
                $detail.authenticationStepResultDetail -match "(?i)(mfa|multifactor|secondfactor|totp|oath|push|succeeded)") {
                $mfaIndicators += "StepDetail:$($detail.authenticationStepResultDetail)"
            }
            
            # Check authentication methods
            if ($detail.authenticationMethod -and 
                $detail.authenticationMethod -match "(?i)(mfa|phone|fido|authenticator|sms|windowshello|oath|totp|microsoftauthenticator|push|biometric)") {
                $mfaIndicators += "AuthMethod:$($detail.authenticationMethod)"
            }
            
            # Check for successful second factor
            if ($detail.succeeded -eq $true -and $detail.authenticationStepRequirement -match "(?i)(mfa|multifactor|secondfactor)") {
                $mfaIndicators += "SecondFactor:Succeeded"
            }
        }
    }
    
    # Check 5: Multiple authentication steps (implies MFA)
    if ($SignIn.AuthenticationDetails -and $SignIn.AuthenticationDetails.Count -gt 1) {
        $successfulSteps = ($SignIn.AuthenticationDetails | Where-Object { $_.succeeded -eq $true }).Count
        if ($successfulSteps -gt 1) {
            $mfaIndicators += "MultiStep:$successfulSteps"
        }
    }
    
    # Check 6: Conditional Access with non-single factor
    if ($SignIn.ConditionalAccessStatus -eq "success" -and 
        $SignIn.AuthenticationRequirement -ne "singleFactorAuthentication") {
        $mfaIndicators += "CA:NonSingleFactor"
    }
    
    if ($IsDebug -and $mfaIndicators.Count -gt 0) {
        Write-Host "    MFA Indicators: $($mfaIndicators -join ', ')" -ForegroundColor Green
    } elseif ($IsDebug) {
        Write-Host "    No MFA indicators found" -ForegroundColor Red
    }
    
    return $mfaIndicators.Count -gt 0
}

# Get group memberships in batches
Write-Host "Getting group memberships in batches..." -ForegroundColor Yellow
$userGroups = @{}
$processed = 0

for ($i = 0; $i -lt $activeUsers.Count; $i += $BatchSize) {
    $batch = $activeUsers[$i..([Math]::Min($i + $BatchSize - 1, $activeUsers.Count - 1))]
    
    foreach ($user in $batch) {
        try {
            $groups = Get-MgUserMemberOf -UserId $user.Id -All -ErrorAction SilentlyContinue |
                     Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' } |
                     Select-Object -ExpandProperty Id
            $userGroups[$user.Id] = $groups
        } catch {
            $userGroups[$user.Id] = @()
        }
    }
    
    $processed += $batch.Count
    if ($processed % 500 -eq 0) {
        Write-Host "  Group memberships: $processed/$($activeUsers.Count)" -ForegroundColor Gray
    }
}

Write-Host "  Completed group memberships for $($activeUsers.Count) users" -ForegroundColor Gray

# Get auth method counts if requested
$authMethodCounts = @{}
if (-not $SkipAuthMethods) {
    Write-Host "Getting auth method counts..." -ForegroundColor Yellow
    $processed = 0
    
    foreach ($user in $activeUsers) {
        try {
            $methods = Get-MgUserAuthenticationMethod -UserId $user.Id -ErrorAction SilentlyContinue
            $authMethodCounts[$user.Id] = $methods.Count
        } catch {
            $authMethodCounts[$user.Id] = 0
        }
        
        $processed++
        if ($processed % 500 -eq 0) {
            Write-Host "  Auth methods: $processed/$($activeUsers.Count)" -ForegroundColor Gray
        }
    }
}

# Get recent sign-ins with enhanced MFA detection
Write-Host "Getting recent sign-ins (last $SignInDays days)..." -ForegroundColor Green
$cutoffDate = (Get-Date).AddDays(-$SignInDays)
$signinStats = @{}

try {
    # Get MORE sign-ins to ensure comprehensive coverage
    $allSignins = Get-MgAuditLogSignIn -Filter "createdDateTime ge $($cutoffDate.ToString('yyyy-MM-dd'))T00:00:00Z" -Top 50000
    
    Write-Host "  Retrieved $($allSignins.Count) total sign-ins, analyzing for MFA..." -ForegroundColor Gray
    
    # Only consider sign-ins for filtered users
    $userUpns = $activeUsers.UserPrincipalName
    $filteredSignins = $allSignins | Where-Object { $userUpns -contains $_.UserPrincipalName }
    
    Write-Host "  Filtered to $($filteredSignins.Count) sign-ins for our users" -ForegroundColor Gray
    
    # Debug specific users if requested
    if ($DebugUser) {
        $debugUserSignins = $filteredSignins | Where-Object { $_.UserPrincipalName -match $DebugUser }
        Write-Host "  Debug: Found $($debugUserSignins.Count) sign-ins for debug user '$DebugUser'" -ForegroundColor Cyan
        
        if ($debugUserSignins.Count -gt 0) {
            Write-Host "  Analyzing debug user sign-ins..." -ForegroundColor Yellow
            foreach ($signin in $debugUserSignins | Select-Object -First 3) {
                Write-Host "    Sign-in: $($signin.CreatedDateTime) - App: $($signin.AppDisplayName)" -ForegroundColor Gray
                $isMfa = Test-IsMfaSignIn -SignIn $signin -IsDebug $true
                Write-Host "    Is MFA: $isMfa" -ForegroundColor $(if ($isMfa) { "Green" } else { "Red" })
                Write-Host ""
            }
        }
    }
    
    # Check for Kim Suarez specifically
    $kimSignins = $filteredSignins | Where-Object { $_.UserPrincipalName -match "kim.*suarez" }
    if ($kimSignins.Count -gt 0) {
        Write-Host "  Debug: Found $($kimSignins.Count) sign-ins for Kim Suarez" -ForegroundColor Cyan
        Write-Host "  Analyzing first few Kim Suarez sign-ins..." -ForegroundColor Yellow
        
        foreach ($signin in $kimSignins | Select-Object -First 3) {
            Write-Host "    Sign-in: $($signin.CreatedDateTime) - App: $($signin.AppDisplayName)" -ForegroundColor Gray
            $isMfa = Test-IsMfaSignIn -SignIn $signin -IsDebug $true
            Write-Host "    Is MFA: $isMfa" -ForegroundColor $(if ($isMfa) { "Green" } else { "Red" })
            Write-Host ""
        }
    }
    
    # Enhanced MFA detection using the new function
    $mfaSignins = $filteredSignins | Where-Object { Test-IsMfaSignIn -SignIn $_ }
    
    Write-Host "  Identified $($mfaSignins.Count) MFA sign-ins using enhanced detection" -ForegroundColor Yellow
    
    # Build sign-in lookup table
    $mfaSignins | Group-Object UserPrincipalName | ForEach-Object {
        if ($_.Name -and $_.Name -ne "") {
            $signinStats[$_.Name] = @{
                Count = $_.Count
                Latest = ($_.Group | Sort-Object CreatedDateTime -Descending | Select-Object -First 1).CreatedDateTime
                Apps = ($_.Group | Select-Object -ExpandProperty AppDisplayName | Sort-Object -Unique) -join ", "
            }
        }
    }
    
    Write-Host "  Found MFA activity for $($signinStats.Keys.Count) users" -ForegroundColor Yellow
    
} catch {
    Write-Host "  Warning: Could not retrieve sign-in data - $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host "  This may be due to insufficient permissions. Required: AuditLog.Read.All" -ForegroundColor Yellow
}

# Generate final report
Write-Host "Generating final report..." -ForegroundColor Green
$results = [System.Collections.ArrayList]::new()

foreach ($user in $activeUsers) {
    $userGroupIds = $userGroups[$user.Id]
    $coverage = Test-FastMfaCoverage -UserId $user.Id -UserGroups $userGroupIds -PolicyLookup $policyLookup

    $signinData = $signinStats[$user.UserPrincipalName]
    $mfaSignInCount = if ($signinData) { $signinData.Count } else { 0 }
    $lastMfaSignIn = if ($signinData) { $signinData.Latest } else { "No recent MFA sign-ins" }
    $mfaApps = if ($signinData) { $signinData.Apps } else { "None" }
    $hasMfaActivity = $mfaSignInCount -gt 0

    $methodCount = if ($SkipAuthMethods) { "Skipped" } else { $authMethodCounts[$user.Id] }

    [void]$results.Add([PSCustomObject]@{
        UserPrincipalName = $user.UserPrincipalName
        DisplayName = $user.DisplayName
        UserId = $user.Id
        CoveredByMfaPolicy = $coverage.IsCovered
        CoveringPolicies = $coverage.PolicyNames
        PolicyCount = $coverage.Count
        AuthMethodCount = $methodCount
        HasRecentMfaActivity = $hasMfaActivity
        MfaSignInCount = $mfaSignInCount
        LastMfaSignIn = $lastMfaSignIn
        MfaApplications = $mfaApps
        RiskLevel = if (-not $coverage.IsCovered -and -not $hasMfaActivity) { "HIGH" } 
                   elseif (-not $coverage.IsCovered -and $hasMfaActivity) { "MEDIUM" }
                   else { "LOW" }
    })
}

# Export results with error handling
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outputPath = ".\MFA_Audit_Enhanced_$timestamp.csv"

try {
    $results | Export-Csv -Path $outputPath -NoTypeInformation
    Write-Host "Report successfully saved: $outputPath" -ForegroundColor Green
}
catch {
    Write-Host "ERROR: Failed to save report to $outputPath" -ForegroundColor Red
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    
    # Try alternative location
    $altPath = "$env:TEMP\MFA_Audit_Enhanced_$timestamp.csv"
    try {
        $results | Export-Csv -Path $altPath -NoTypeInformation
        Write-Host "Report saved to alternative location: $altPath" -ForegroundColor Yellow
    }
    catch {
        Write-Host "CRITICAL: Unable to save report anywhere. Data is in memory only." -ForegroundColor Red
    }
}

# Calculate and display statistics
$stats = @{
    Total = $results.Count
    Covered = ($results | Where-Object CoveredByMfaPolicy -eq $true).Count
    RecentActivity = ($results | Where-Object HasRecentMfaActivity -eq $true).Count
    HighRisk = ($results | Where-Object RiskLevel -eq "HIGH").Count
    MediumRisk = ($results | Where-Object RiskLevel -eq "MEDIUM").Count
}

$elapsed = (Get-Date) - $startTime

# Display results
Write-Host "`n=== ENHANCED MFA AUDIT RESULTS ===" -ForegroundColor Cyan
Write-Host "Completed in: $($elapsed.TotalSeconds.ToString('F1')) seconds" -ForegroundColor Green
Write-Host "Total Non-Test Users: $($stats.Total)" -ForegroundColor White
Write-Host "Covered by MFA Policy: $($stats.Covered) ($([math]::Round($stats.Covered/$stats.Total*100,1))%)" -ForegroundColor Green
Write-Host "Recent MFA Activity (last $SignInDays days): $($stats.RecentActivity) ($([math]::Round($stats.RecentActivity/$stats.Total*100,1))%)" -ForegroundColor Blue
Write-Host "High Risk (No Policy + No Activity): $($stats.HighRisk)" -ForegroundColor Red
Write-Host "Medium Risk (No Policy but has Activity): $($stats.MediumRisk)" -ForegroundColor Yellow

# Show Kim Suarez result specifically
$kimResult = $results | Where-Object { $_.UserPrincipalName -match "kim.*suarez" }
if ($kimResult) {
    Write-Host "`nKim Suarez Result:" -ForegroundColor Cyan
    $kimResult | Select-Object UserPrincipalName, HasRecentMfaActivity, MfaSignInCount, LastMfaSignIn | Format-List
}

# Show sample of users with MFA activity
if ($stats.RecentActivity -gt 0) {
    Write-Host "`nSample users with MFA activity:" -ForegroundColor Green
    $results | Where-Object HasRecentMfaActivity -eq $true | 
               Select-Object UserPrincipalName, MfaSignInCount, LastMfaSignIn, MfaApplications -First 5 | 
               Format-Table -AutoSize
}

# Show high-risk users if any
if ($stats.HighRisk -gt 0) {
    Write-Host "`nHigh Risk Users (No MFA Policy + No Recent Activity):" -ForegroundColor Red
    $results | Where-Object RiskLevel -eq "HIGH" | 
               Select-Object UserPrincipalName, DisplayName | 
               Format-Table -AutoSize
}

try {
    Disconnect-MgGraph -ErrorAction SilentlyContinue
    Write-Host "Enhanced audit completed successfully!" -ForegroundColor Cyan
}
catch {
    Write-Host "Warning: Could not disconnect from Graph (this is usually harmless)" -ForegroundColor Yellow
}