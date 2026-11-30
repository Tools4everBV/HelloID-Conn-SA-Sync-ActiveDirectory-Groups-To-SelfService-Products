# HelloID-Conn-SA-Sync-AD-Groups-To-SelfService-Products

> [!IMPORTANT]
> **Best Practice - Maximum Synchronization Frequency: Once per day**
>
> Why this maximum? New resources are typically created daily or weekly, not hourly. More frequent synchronization causes unnecessary API calls and processing load on both source systems and HelloID without business value.
>
> If a higher frequency is required for your organization, please contact Tools4ever Support. This helps us understand your use case and provide proper guidance.

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible to acquire the connection details such as username, password, certificate, etc. You might even need to sign a contract or agreement with the supplier before implementing this connector. Please contact the client's application manager to coordinate the connector requirements.

> [!WARNING]
> **Version 3.0.0 contains breaking changes!**
>
> This version introduces a complete restructuring of the configuration approach. Do not blindly upgrade from version 2.x without reviewing and migrating your configuration!
>
> **Major breaking changes:**
> - Configuration variables have been renamed (e.g., `$ProductSkuPrefix` → `$productIdentifierPrefix`)
> - Product configuration now uses a function-based approach (`New-HelloIDProductConfiguration`)
> - Resource owner mode changed from `$calculateProductResourceOwnerPrefixSuffix` to `$resourceOwnerMode` with "Fixed" or "Calculated" values
> - Update behavior settings have been restructured with new safety controls
>
> **Before upgrading:**
> 1. Review the [CHANGELOG.md](CHANGELOG.md) for all changes
> 2. Back up your current configuration
> 3. Test the new version in a non-production environment first
> 4. Migrate your configuration according to the new structure
>
> See [Configuration options](#configuration-options) below for the new configuration structure.

## Table of Contents
- [HelloID-Conn-SA-Sync-AD-Groups-To-SelfService-Products](#helloid-conn-sa-sync-ad-groups-to-selfservice-products)
  - [Table of Contents](#table-of-contents)
  - [Description](#description)
  - [Getting started](#getting-started)
    - [Requirements](#requirements)
    - [HelloID-specific configuration](#helloid-specific-configuration)
    - [Connection settings](#connection-settings)
    - [Configuration options](#configuration-options)
      - [Script Behavior](#script-behavior)
      - [Product Lifecycle](#product-lifecycle)
      - [Source Data Selection](#source-data-selection)
      - [Product Identification](#product-identification)
      - [Product Configuration](#product-configuration)
      - [Resource Owner Configuration](#resource-owner-configuration)
      - [Update Behavior](#update-behavior)
  - [Remarks](#remarks)
    - [Products are created and removed automatically](#products-are-created-and-removed-automatically)
    - [Function-based product configuration](#function-based-product-configuration)
    - [Test run mode](#test-run-mode)
    - [Designed for on-premises Active Directory](#designed-for-on-premises-active-directory)
  - [Getting help](#getting-help)
  - [HelloID docs](#helloid-docs)

## Description

HelloID-Conn-SA-Sync-AD-Groups-To-SelfService-Products is a scheduled task designed for use with HelloID Service Automation (SA). This task automatically synchronizes Active Directory groups to HelloID Self Service products, enabling users to request group membership through the HelloID catalog.

By using this scheduled task, you will have the ability to:

1. Automatically create HelloID Self Service products for each group in scope
2. Update product properties when group details change (e.g., product name when group name changes)
3. Remove or disable products when groups are no longer in scope
4. Configure product actions that grant group membership when products are requested

This eliminates the need to manually create and maintain products for each group, especially valuable in organizations with many Active Directory groups.

## Getting started

### Requirements

- Windows PowerShell 5.1 installed on the server where the HelloID agent and Service Automation agent are running
- Active Directory PowerShell module installed and available. See the [Microsoft documentation](https://learn.microsoft.com/en-us/powershell/module/activedirectory/?view=windowsserver2022-ps) for more information
- Required to run On-Premises (not supported with Cloud Agent as it requires access to Active Directory)
- The synchronization must be configured to meet your requirements before scheduling

### HelloID-specific configuration

Once you have access to your Active Directory environment, configure the following HelloID-specific requirements.

**Active Directory permissions:**

The account running the scheduled task requires the following permissions:
- Read access to the OUs containing the groups you want to synchronize
- Read group properties (objectGUID, name, samAccountName, description, distinguishedName, managedBy, SID)
- For product actions: Ability to add/remove users to/from groups

> [!NOTE]
> The scheduled task runs on a server with the HelloID agent installed. Ensure this server has network connectivity to your Active Directory domain controllers and that the account has appropriate permissions.

### Connection settings

The following global variables must be configured in HelloID when setting up the scheduled task.

| Variable name | Description | Required |
| ------------- | ----------- | -------- |
| portalBaseUrl | The base URL of your HelloID portal | Yes (Default Global Variable) |
| portalApiKey | The API key for HelloID portal access | Yes (Default Global Variable) |
| portalApiSecret | The API secret for HelloID portal access | Yes (Default Global Variable) |

> [!NOTE]
> When running inside HelloID, `portalBaseUrl`, `portalApiKey`, and `portalApiSecret` are provided automatically as default global variables.

### Configuration options

The scheduled task includes extensive configuration options organized into logical sections. All configuration is done directly in the PowerShell script through variables and functions. Below is an overview of the main configuration areas.

#### Script Behavior

Controls testing and logging behavior:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$dryRun` | If $true, shows what would happen without making changes | `$false` |
| `$verboseLogging` | If $true, logs every action (generates lots of log data) | `$false` |
| `$testRun` | If $true, limits operations based on max values below | `$true` |
| `$testRunMaxCreates` | Maximum products to CREATE in test run | `1` |
| `$testRunMaxUpdates` | Maximum products to UPDATE in test run | `1` |
| `$testRunMaxDeletes` | Maximum products to DELETE in test run | `1` |

#### Product Lifecycle

Safety thresholds and removal behavior:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$createThreshold` | Safety limit: the run is blocked when the number of NEW products to create reaches this value (e.g. 10 blocks 10 or more) | `10` |
| `$updateThreshold` | Safety limit: the run is blocked when the number of EXISTING products to update reaches this value | `10` |
| `$removeThreshold` | Safety limit: the run is blocked when the number of products to disable/remove reaches this value | `10` |
| `$removeProductBehavior` | What happens when a product no longer exists: "None", "Disable", or "Remove" | `"Remove"` |
| `$removeResourceOwnerGroupWithProduct` | Remove resource owner group when product is removed | `$true` |

#### Source Data Selection

Controls which groups are synchronized:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$adGroupPropertiesToRetrieve` | Array of AD group properties to retrieve | See script for full list |
| `$adGroupsFilter` | Filter which AD groups to sync (e.g., `"name -like 'App-*'"`) | `$null` (all groups) |
| `$adGroupsOUs` | Array of OUs to search for groups (e.g., `@("OU=Groups,DC=domain,DC=local")`) | `$null` (all OUs) |

> [!NOTE]
> - When `$adGroupsFilter` is `$null` or empty, ALL groups will be retrieved
> - When `$adGroupsOUs` is `$null` or empty, ALL OUs will be searched
> - Use filters and OU restrictions to limit the scope and improve performance

#### Product Identification

Defines how products are uniquely identified:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$productIdentifierPrefix` | Prefix used in product codes (max 8 characters, UPPERCASE, no dashes) | `"APPGRP"` |
| `$sourceObjectUniqueProperty` | Source object property used to uniquely identify objects | `"objectGUID"` |

#### Product Configuration

The `New-HelloIDProductConfiguration` function defines all product properties. This function is called once per group and returns a hashtable containing:

- **Identification & Naming**: Code, Name, Description, SourceIdentifier
- **Visibility & Access**: Visibility, AccessGroups
- **Request Settings**: RequestCommentOption, AllowMultipleRequests
- **Approval & Workflow**: ApprovalWorkflowId
- **Appearance**: UseFaIcon, FaIcon, Icon
- **Category**: Category name
- **Form**: FormId (optional)
- **Lifecycle**: ReturnOnUserDisable
- **Time Limits**: HasTimeLimit, ManagerCanOverrideDuration, LimitType, OwnershipMaxDuration
- **Agent Pool**: AgentPool name
- **Pricing**: ShowPrice, Price (optional)
- **Risk Assessment**: HasRiskFactor, RiskFactor (optional)
- **Limits**: MaxCount (optional)
- **Product Actions**: onRequest, onApprove, onDeny, onReturn, onWithdrawn

> [!TIP]
> The function includes comprehensive inline documentation explaining each property. Review the script to customize product configuration to your requirements.

#### Resource Owner Configuration

Determines who manages the products:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$resourceOwnerMode` | "Fixed" (same group for all), "Calculated" (unique per product) or "ManagedBy" (group from the managedBy attribute of the AD group) | `"Calculated"` |
| `$productResourceOwner` | Resource owner group when using Fixed mode | `"Local/__HelloID_Administrators"` |
| `$managedByResourceOwnerGroupSource` | Source of the managedBy resource owner groups in HelloID (ManagedBy mode only) | `"AD.LAN"` |
| `$calculatedResourceOwnerGroupSource` | Source for calculated groups: "AzureAD" or "Local" | `"Local"` |
| `$calculatedResourceOwnerGroupPrefix` | Prefix for calculated resource owner group names | `""` |
| `$calculatedResourceOwnerGroupSuffix` | Suffix for calculated resource owner group names | `" Resource Owner"` |

#### Update Behavior

Controls when and how existing products are updated:

| Variable | Description | Default |
| -------- | ----------- | ------- |
| `$overwriteExistingProduct` | If $true, updates existing products with configured properties | `$true` |
| `$productPropertiesToUpdate` | Array of product property names to update | `@("name")` |
| `$updateResourceOwnerGroupOnNameChange` | Rename resource owner groups when source names change (Calculated mode only) | `$true` |
| `$accessGroupUpdateBehavior` | How to update access groups: "None", "Add", or "Replace" | `"None"` |
| `$overwriteExistingProductAction` | If $true, overwrites existing product action scripts | `$false` |
| `$addMissingProductAction` | If $true, adds new actions to existing products | `$false` |
| `$removeUnconfiguredActions` | If $true, removes actions not in `$actionsToUpdate` | `$false` |
| `$actionsToUpdate` | Hashtable specifying which actions to update | See script |

> [!WARNING]
> - Setting `$overwriteExistingProduct` to `$true` will update ALL products matching the filter
> - Overwriting or removing actions is IRREVERSIBLE - make backups before enabling
> - Set update variables back to `$false` after bulk updates to prevent unintended changes

## Remarks

### Products are created and removed automatically

By default, this scheduled task both creates AND removes (or disables) products automatically. The `$removeProductBehavior` setting controls what happens to products when groups are no longer in scope:

- `"None"`: Keep products even when they no longer exist (requires manual cleanup)
- `"Disable"`: Disable products when they no longer exist (reversible, recommended for testing)
- `"Remove"`: Permanently delete products when they no longer exist (irreversible)

> [!WARNING]
> Make sure your configuration is correct before running in production, especially the `$removeProductBehavior` setting. Use `$testRun = $true` and `$dryRun = $true` for initial testing.

### ManagedBy resource owner mode

With `$resourceOwnerMode = "ManagedBy"` the resource owner group of a product is taken from the `managedBy` attribute of the AD group:

- Only AD groups whose `managedBy` is a **group** are synced. AD groups with an empty, user or unresolvable `managedBy` are out of scope.
- An existing product of a group that falls out of scope (for example because `managedBy` is changed to a user) becomes obsolete and is handled by `$removeProductBehavior`. With `"Remove"` the product is permanently deleted.
- The managedBy group is looked up in HelloID as `[$managedByResourceOwnerGroupSource]/[name of the managedBy group]`. If it does not exist in HelloID, no resource owner group is set and a warning is logged. A next run sets it (when `"resourceOwnerGroup"` is part of `$productPropertiesToUpdate`).
- In Fixed and ManagedBy mode the resource owner group is never removed together with the product. In Calculated mode only Local groups whose name matches the calculated naming convention are removed.

### Function-based product configuration

Version 3.0.0 introduces a function-based approach to product configuration. Instead of configuring properties through multiple script variables, all product settings are now defined in the `New-HelloIDProductConfiguration` function. This provides:

- **Better organization**: All product properties in one place
- **Comprehensive documentation**: Every property includes detailed inline comments
- **Flexibility**: Easily customize products per group using PowerShell logic
- **Maintainability**: Changes to product structure are easier to implement

### Test run mode

The scheduled task includes a test run mode to limit operations during testing:

```powershell
$testRun = $true
$testRunMaxCreates = 1  # Only create 1 product
$testRunMaxUpdates = 1  # Only update 1 product
$testRunMaxDeletes = 1  # Only delete/disable 1 product
```

When `$testRun = $true`, the task will still retrieve ALL groups for correct comparison, but will limit the actual create/update/delete operations. This allows you to safely test the synchronization behavior without affecting all products.

> [!TIP]
> Set `$testRun = $false` only after you've verified the task works correctly with test limits enabled.

### Designed for on-premises Active Directory

This scheduled task is designed to work with on-premises Active Directory:

- **No App Registration required**: Unlike cloud-based syncs, this uses standard AD PowerShell cmdlets
- **Runs on HelloID agent server**: The task must run on a server with access to Active Directory
- **Uses Active Directory module**: Requires the Active Directory PowerShell module to be installed
- **Domain authentication**: Uses the credentials of the account running the HelloID Service Automation agent

> [!NOTE]
> This sync is designed to work in combination with the [ActiveDirectory Groupmemberships to Productassignments Sync](https://github.com/Tools4everBV/HelloID-Conn-SA-Sync-ActiveDirectory-Groupmemberships-To-SelfService-Productassignments).

## Getting help

> [!TIP]
> For more information on how to configure a HelloID PowerShell scheduled task, please refer to our [documentation](https://docs.helloid.com/en/service-automation/scheduled-tasks.html) pages.

## HelloID docs

The official HelloID documentation can be found at: https://docs.helloid.com/