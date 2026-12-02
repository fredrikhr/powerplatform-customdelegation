using Microsoft.Xrm.Sdk.Query;

using FredrikHr.PowerPlatformSdkExtensions.PluginRuntime.Entities;

namespace FredrikHr.PowerPlatformCustomDelegation.Entities;

public static class AgentManagedIdentity
{
    public static ColumnSet ColumnSet { get; } = new(
        [
            .. ManagedIdentity.ColumnSet.Columns,
            ManagedIdentity.Fields.IdentityType,
            ManagedIdentity.Fields.ParentAgentBlueprintId,
            ManagedIdentity.Fields.ParentAgentIdentityId,
            ManagedIdentity.Fields.ObjectId,
        ]);

    extension(ManagedIdentity)
    {
        public static ColumnSet AgentColumnSet => ColumnSet;
    }
}