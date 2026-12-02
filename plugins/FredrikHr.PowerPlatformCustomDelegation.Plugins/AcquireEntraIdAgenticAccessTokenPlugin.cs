using Microsoft.Identity.Client;

using FredrikHr.PowerPlatformCustomDelegation.Common;
using FredrikHr.PowerPlatformCustomDelegation.Entities;
using FredrikHr.PowerPlatformSdkExtensions.PluginRuntime;
using FredrikHr.PowerPlatformSdkExtensions.PluginRuntime.Entities;

namespace FredrikHr.PowerPlatformCustomDelegation.Plugins;

public sealed class AcquireEntraIdAgenticAccessTokenPlugin() :
    AcquireAccessTokenPlugin(), IPlugin
{
    private const StringComparison CmpOrdIgn = StringComparison.OrdinalIgnoreCase;

    internal static class InputParameterNames
    {
        internal const string AgentBlueprint = nameof(AgentBlueprint);
        internal const string AgentIdentity = nameof(AgentIdentity);
        internal const string AgentUserAccount = nameof(AgentUserAccount);
        internal const string ClientCredentialsSource = nameof(ClientCredentialsSource);
        internal const string EntraIdTokenExchangeAudience = nameof(EntraIdTokenExchangeAudience);
        internal const string Scopes = nameof(Scopes);
    }

    private static void EnsureValidateAgentUserAccountInputParameter(
        PluginExecutionInformation execInfo,
        ParameterCollection inputs)
    {
        if (!inputs.TryGetValue(
            InputParameterNames.AgentUserAccount,
            out Entity? agentUserEntity) ||
            agentUserEntity is null)
        {
            return;
        }

        switch (agentUserEntity)
        {
            case Entity e
            when SystemUser.EntityLogicalName.Equals(e.LogicalName, CmpOrdIgn):
                EnsureValidateAgentUserAccountInputParameter(
                    execInfo,
                    inputs,
                    e.ToEntity<SystemUser>());
                break;
            case Entity e
            when ManagedIdentity.EntityLogicalName.Equals(e.LogicalName, CmpOrdIgn):
                EnsureValidateAgentUserAccountInputParameter(
                    execInfo,
                    inputs,
                    e.ToEntity<ManagedIdentity>());
                break;
            case SystemUser usr:
                EnsureValidateAgentUserAccountInputParameter(execInfo, inputs, usr);
                break;
            case ManagedIdentity mi:
                EnsureValidateAgentUserAccountInputParameter(execInfo, inputs, mi);
                break;
            default:
                throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.BadRequest,
                    message: $"Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}. Allowed entities: {SystemUser.EntityLogicalName}, {ManagedIdentity.EntityLogicalName}");
        };
    }

    private static void EnsureValidateAgentUserAccountInputParameter(
        PluginExecutionInformation execInfo,
        ParameterCollection inputs,
        SystemUser agentUserEntity)
    {
        bool hasUpnOrOid =
            agentUserEntity.AzureActiveDirectoryObjectId.HasValue ||
            !string.IsNullOrEmpty(agentUserEntity.DomainName);
        bool hasType = agentUserEntity.SystemManagedUserType.HasValue;
        bool hasEntityId = agentUserEntity.SystemUserId.HasValue ||
            agentUserEntity.Id != Guid.Empty;

        if (!(hasUpnOrOid && hasType))
        {
            if (!hasEntityId)
            {
                throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.BadRequest,
                    message: $"Missing required attributes for Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}.");
            }

            agentUserEntity = execInfo.SystemDataverseClient.Retrieve(
                SystemUser.EntityLogicalName,
                agentUserEntity.SystemUserId ?? agentUserEntity.Id,
                SystemUser.AgentUserColumnSet) switch
            {
                SystemUser usr => usr,
                Entity e => e.ToEntity<SystemUser>(),
                _ => throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.NotFound,
                    message: $"Unable to retrieve entity '{agentUserEntity.LogicalName}' with Id {agentUserEntity.SystemUserId ?? agentUserEntity.Id} from Dataverse."),
            };
        }

        inputs[InputParameterNames.AgentUserAccount] = agentUserEntity;

        systemuser_systemmanagedusertype agentUserType =
            agentUserEntity.SystemManagedUserType.GetValueOrDefault();
        if (agentUserType != systemuser_systemmanagedusertype.AgenticUser)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount} has invalid value for attribute '{SystemUser.Fields.SystemManagedUserType}': Expected {systemuser_systemmanagedusertype.AgenticUser} ({systemuser_systemmanagedusertype.AgenticUser:D}), but got {agentUserType} ({agentUserType:D})");
        }

        hasUpnOrOid =
            agentUserEntity.AzureActiveDirectoryObjectId.HasValue ||
            !string.IsNullOrEmpty(agentUserEntity.DomainName);
        if (!hasUpnOrOid)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Missing required attributes for Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}: Either {SystemUser.Fields.AzureActiveDirectoryObjectId} or {SystemUser.Fields.DomainName} must be specified.");
        }
    }

    private static void EnsureValidateAgentUserAccountInputParameter(
        PluginExecutionInformation execInfo,
        ParameterCollection inputs,
        ManagedIdentity agentUserEntity)
    {
        bool hasIdType = agentUserEntity.IdentityType.HasValue;
        bool hasOid = agentUserEntity.ObjectId.HasValue;
        bool hasEntityId =
            agentUserEntity.ManagedIdentityId.HasValue ||
            agentUserEntity.Id != Guid.Empty;

        if (!(hasIdType && hasOid))
        {
            if (!hasEntityId)
            {
                throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.BadRequest,
                    message: $"Missing required attributes for Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}.");
            }

            agentUserEntity = execInfo.SystemDataverseClient.Retrieve(
                SystemUser.EntityLogicalName,
                agentUserEntity.ManagedIdentityId ?? agentUserEntity.Id,
                ManagedIdentity.AgentColumnSet) switch
            {
                ManagedIdentity mi => mi,
                Entity e => e.ToEntity<ManagedIdentity>(),
                _ => throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.NotFound,
                    message: $"Unable to retrieve entity '{agentUserEntity.LogicalName}' with Id {agentUserEntity.ManagedIdentityId ?? agentUserEntity.Id} from Dataverse."),
            };
        }

        inputs[InputParameterNames.AgentUserAccount] = agentUserEntity;

        identitytype agentIdType =
            agentUserEntity.IdentityType.GetValueOrDefault();
        if (agentIdType != identitytype.AgentUser)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount} has invalid value for attribute '{ManagedIdentity.Fields.IdentityType}': Expected {identitytype.AgentUser} ({identitytype.AgentUser:D}), but got {agentIdType} ({agentIdType:D})");
        }

        hasOid = agentUserEntity.ObjectId.HasValue;
        if (!hasOid)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Missing required attributes for Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}: {ManagedIdentity.Fields.ObjectId} must be specified.");
        }

        if (!inputs.ContainsKey(InputParameterNames.AgentIdentity) &&
            agentUserEntity.ParentAgentIdentityId.HasValue)
        {
            ManagedIdentity agentIdEntity = new()
            {
                IdentityType = identitytype.AgentId,
                TenantId = agentUserEntity.TenantId,
                ApplicationId = agentUserEntity.ParentAgentIdentityId,
                ParentAgentBlueprintId = agentUserEntity.ParentAgentBlueprintId,

                statecode = agentUserEntity.statecode,
                statuscode = agentUserEntity.statuscode,
                SubjectScope = agentUserEntity.SubjectScope,
                CredentialSource = agentUserEntity.CredentialSource,
                ClientSecret = agentUserEntity.ClientSecret,
                KeyVaultReferenceId = agentUserEntity.KeyVaultReferenceId,
            };
            inputs[InputParameterNames.AgentIdentity] = agentIdEntity;
        }
    }

    private static void EnsureValidateAgentIdentityInputParameter(
        PluginExecutionInformation execInfo,
        ParameterCollection inputs)
    {
        _ = inputs.TryGetValue(
            InputParameterNames.AgentIdentity,
            out Entity? agentIdEntity);

        switch (agentIdEntity)
        {
            case Entity e
            when ManagedIdentity.EntityLogicalName.Equals(e.LogicalName, CmpOrdIgn):
                EnsureValidateAgentIdentityInputParameter(
                    execInfo,
                    inputs,
                    e.ToEntity<ManagedIdentity>());
                break;
            case ManagedIdentity mi:
                EnsureValidateAgentIdentityInputParameter(execInfo, inputs, mi);
                break;
        };
    }

    private static void EnsureValidateAgentIdentityInputParameter(
        PluginExecutionInformation execInfo,
        ParameterCollection inputs,
        ManagedIdentity agentIdEntity)
    {
        bool hasIdType = agentIdEntity.IdentityType.HasValue;
        bool hasAppId = agentIdEntity.ApplicationId.HasValue;
        bool hasEntityId =
            agentIdEntity.ManagedIdentityId.HasValue ||
            agentIdEntity.Id != Guid.Empty;

        if (!(hasIdType && hasAppId))
        {
            if (!hasEntityId)
            {
                throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.BadRequest,
                    message: $"Missing required attributes for Entity '{agentIdEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentIdentity}.");
            }

            agentIdEntity = execInfo.SystemDataverseClient.Retrieve(
                SystemUser.EntityLogicalName,
                agentIdEntity.ManagedIdentityId ?? agentIdEntity.Id,
                ManagedIdentity.AgentColumnSet) switch
            {
                ManagedIdentity mi => mi,
                Entity e => e.ToEntity<ManagedIdentity>(),
                _ => throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.NotFound,
                    message: $"Unable to retrieve entity '{agentIdEntity.LogicalName}' with Id {agentIdEntity.ManagedIdentityId ?? agentIdEntity.Id} from Dataverse."),
            };
        }

        inputs[InputParameterNames.AgentIdentity] = agentIdEntity;

        identitytype agentIdType =
            agentIdEntity.IdentityType.GetValueOrDefault();
        if (agentIdType != identitytype.AgentId)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Entity '{agentIdEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentIdentity} has invalid value for attribute '{ManagedIdentity.Fields.IdentityType}': Expected {identitytype.AgentId} ({identitytype.AgentId:D}), but got {agentIdType} ({agentIdType:D})");
        }

        hasAppId = agentIdEntity.ApplicationId.HasValue;
        if (!hasAppId)
        {
            throw new InvalidPluginExecutionException(
                httpStatus: PluginHttpStatusCode.BadRequest,
                message: $"Missing required attributes for Entity '{agentIdEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentIdentity}: {ManagedIdentity.Fields.ApplicationId} must be specified.");
        }

        if (!inputs.ContainsKey(InputParameterNames.AgentBlueprint) &&
            agentIdEntity.ParentAgentBlueprintId.HasValue)
        {
            ManagedIdentity agentBlueprintEntity = new()
            {
                IdentityType = identitytype.AgentIdentityBlueprint,
                TenantId = agentIdEntity.TenantId,
                ApplicationId = agentIdEntity.ParentAgentBlueprintId,

                statecode = agentIdEntity.statecode,
                statuscode = agentIdEntity.statuscode,
                SubjectScope = agentIdEntity.SubjectScope,
                CredentialSource = agentIdEntity.CredentialSource,
                ClientSecret = agentIdEntity.ClientSecret,
                KeyVaultReferenceId = agentIdEntity.KeyVaultReferenceId,
            };
            inputs[InputParameterNames.AgentBlueprint] = agentBlueprintEntity;
        }
    }

    protected override string AcquireAccessTokenCore(
        IServiceProvider serviceProvider,
        PluginExecutionInformation info)
    {
        _ = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        info ??= new(serviceProvider);
        var context = serviceProvider.Get<IPluginExecutionContext2>();
        ParameterCollection inputs = context.InputParameters;

        EnsureValidateAgentUserAccountInputParameter(info, inputs);
        EnsureValidateAgentIdentityInputParameter(info, inputs);

        AzureUtility azureUtility = new(new PowerPlatformFicTokenCredential(serviceProvider));
        MsalPluginUtility msalAgentBlueprintUtility = new(
            serviceProvider,
            info,
            azureUtility,
            InputParameterNames.AgentBlueprint,
            InputParameterNames.ClientCredentialsSource);

        _ = inputs.TryGetValue(
            InputParameterNames.Scopes,
            out string[]? scopes
            );
        scopes ??= [];

        msalAgentBlueprintUtility.EnsureMsalConfidentialClientIsAuthorized();

        IConfidentialClientApplication msalAgentBlueprintClient = msalAgentBlueprintUtility
            .CreateMsalClientBuilder()
            .Build();

        if (!inputs.TryGetValue(
            InputParameterNames.EntraIdTokenExchangeAudience,
            out string? entraTokenExchangeAud) ||
            string.IsNullOrEmpty(entraTokenExchangeAud))
        {
            entraTokenExchangeAud = "api://AzureADTokenExchange";
        }
        IEnumerable<string> entraTokenExchangeScopes = [
            $"{entraTokenExchangeAud}/.default",
        ];

        MsalPluginUtility msalAgentIdUtility = new(
            serviceProvider,
            info,
            azureUtility,
            InputParameterNames.AgentIdentity,
            "__guard__unused");
        IConfidentialClientApplication msalAgentIdClient = ConfidentialClientApplicationBuilder
            .CreateWithApplicationOptions(msalAgentIdUtility.MsalClientOptions)
            .WithClientAssertion(async assertionCtx =>
            {
                AcquireTokenForClientParameterBuilder agentBlueprintAcq =
                    msalAgentBlueprintClient
                    .AcquireTokenForClient(entraTokenExchangeScopes)
                    .WithFmiPath(assertionCtx.ClientID);
                AuthenticationResult agentBlueprintAuthResult =
                    await agentBlueprintAcq
                    .ExecuteAsync(assertionCtx.CancellationToken)
                    .ConfigureAwait(continueOnCapturedContext: false);
                return agentBlueprintAuthResult.AccessToken;
            })
            .Build();

        _ = inputs.TryGetValue(
            InputParameterNames.AgentUserAccount,
            out Entity? agentUserEntity
            );
        IEnumerable<string> agentIdScopes =
            agentUserEntity is not null
            ? entraTokenExchangeScopes
            : scopes;
        AcquireTokenForClientParameterBuilder msalAgentIdAcquire =
            msalAgentIdClient
            .AcquireTokenForClient(agentIdScopes);
        AuthenticationResult msalAgentIdAuthResult = msalAgentIdAcquire
            .ExecuteAsync().GetAwaiter().GetResult();

        AuthenticationResult msalAuthResult;
        AcquireTokenByUserFederatedIdentityCredentialParameterBuilder msalAgentUserAcquire;
        switch (agentUserEntity)
        {
            case SystemUser { AzureActiveDirectoryObjectId: Guid agentUserOid1 }:
                msalAgentUserAcquire = msalAgentIdClient.AcquireTokenByUserFederatedIdentityCredential(
                    scopes,
                    agentUserOid1,
                    msalAgentIdAuthResult.AccessToken);
                msalAuthResult = msalAgentUserAcquire
                    .ExecuteAsync().GetAwaiter().GetResult();
                break;
            case SystemUser { DomainName: string agentUserUpn }:
                msalAgentUserAcquire = msalAgentIdClient.AcquireTokenByUserFederatedIdentityCredential(
                    scopes,
                    agentUserUpn,
                    msalAgentIdAuthResult.AccessToken);
                msalAuthResult = msalAgentUserAcquire
                    .ExecuteAsync().GetAwaiter().GetResult();
                break;
            case ManagedIdentity agentUserManagedIdEntity:
                msalAgentUserAcquire = msalAgentIdClient.AcquireTokenByUserFederatedIdentityCredential(
                    scopes,
                    agentUserManagedIdEntity.ObjectId.GetValueOrDefault(),
                    msalAgentIdAuthResult.AccessToken);
                msalAuthResult = msalAgentUserAcquire
                    .ExecuteAsync().GetAwaiter().GetResult();
                break;
            case null:
                msalAuthResult = msalAgentIdAuthResult;
                break;
            default:
                throw new InvalidPluginExecutionException(
                    httpStatus: PluginHttpStatusCode.BadRequest,
                    message: $"Entity '{agentUserEntity.LogicalName}' specified for input parameter {InputParameterNames.AgentUserAccount}. Allowed entities: {SystemUser.EntityLogicalName}, {ManagedIdentity.EntityLogicalName}");
        }
        return msalAuthResult.AccessToken;
    }
}
