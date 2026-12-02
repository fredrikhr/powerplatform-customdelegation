using Microsoft.Xrm.Sdk.Query;

using FredrikHr.PowerPlatformSdkExtensions.PluginRuntime.Entities;

namespace FredrikHr.PowerPlatformCustomDelegation.Entities;

public static class AgentSystemUser
{
    public static ColumnSet ColumnSet { get; } = new(
        SystemUser.Fields.SystemManagedUserType,
        SystemUser.Fields.SystemUserId,
        SystemUser.Fields.FullName,
        SystemUser.Fields.DomainName,
        SystemUser.Fields.InternalEMailAddress,
        SystemUser.Fields.AzureActiveDirectoryObjectId,
        SystemUser.Fields.IsDisabled);

    extension(SystemUser)
    {
        public static ColumnSet AgentUserColumnSet => ColumnSet;
    }
}