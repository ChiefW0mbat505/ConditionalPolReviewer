# ConditionalPolReviewer

A PowerShell-based tool for auditing Microsoft Entra ID (Azure AD) Conditional Access policies and Multi-Factor Authentication (MFA) compliance across your organization.

## Overview

This tool analyzes your Microsoft Entra ID environment to:
- Identify users covered by MFA-enabled Conditional Access policies
- Track actual MFA usage patterns from sign-in logs
- Detect compliance gaps and security risks
- Generate comprehensive audit reports

## Features

- **Comprehensive MFA Detection**: Uses multiple detection methods to identify MFA usage
- **Policy Coverage Analysis**: Maps users to Conditional Access policies through direct assignment and group membership
- **Test User Filtering**: Automatically excludes test accounts (including `test.agent####` patterns)
- **Risk Assessment**: Categorizes users by risk level based on policy coverage and activity
- **Enhanced Debugging**: Detailed analysis for specific users
- **Batch Processing**: Efficient handling of large user populations
- **Detailed Reporting**: CSV export with comprehensive user data

## Prerequisites

### Required PowerShell Modules
```powershell
Install-Module Microsoft.Graph.Authentication -Force
Install-Module Microsoft.Graph.Identity.SignIns -Force  
Install-Module Microsoft.Graph.Users -Force
```

### Required Permissions
The script requires the following Microsoft Graph API permissions:
- `Policy.Read.All` - Read Conditional Access policies
- `Directory.Read.All` - Read user and group information
- `AuditLog.Read.All` - Read sign-in logs

## Usage

### Basic Usage
```powershell
.\MFA-Audit-Script.ps1
```

### Advanced Options
```powershell
# Skip authentication method enumeration for faster execution
.\MFA-Audit-Script.ps1 -SkipAuthMethods

# Debug specific user
.\MFA-Audit-Script.ps1 -DebugUser "kim.suarez"

# Custom timeframe and batch size
.\MFA-Audit-Script.ps1 -SignInDays 14 -BatchSize 500
```

## Output

The script generates a CSV report named `MFA_Audit_Enhanced_YYYYMMDD_HHMMSS.csv` with comprehensive user analysis including MFA policy coverage, recent activity, and risk assessment.

## License

This project is licensed under the MIT License.
