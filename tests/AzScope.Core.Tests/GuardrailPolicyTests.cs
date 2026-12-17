using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G19: the Azure Policy behind each guardrail.</summary>
public class GuardrailPolicyTests
{
    private static PolicyRuleState Rule(string definition, string effect, string reference = "", string mode = "Default", int nonCompliant = 0) => new()
    {
        SubscriptionId = SampleEstate.SubApp, AssignmentId = "/providers/Microsoft.Management/managementGroups/mg/providers/Microsoft.Authorization/policyAssignments/a1",
        AssignmentName = "Landing zone", EnforcementMode = mode, DefinitionId = definition, ReferenceId = reference, Effect = effect, NonCompliant = nonCompliant,
    };

    [Theory]
    [InlineData("/providers/Microsoft.Authorization/policyDefinitions/83a86a26-fd1f-447c-b59d-e51f44264114", "", "pip")]
    [InlineData("/providers/Microsoft.Authorization/policyDefinitions/e71308d3-144b-4262-b144-efdc3cc90517", "", "nsg")]
    [InlineData("/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-MgmtPorts-From-Internet", "", "mgmt")]
    [InlineData("/providers/Microsoft.Authorization/policyDefinitions/0000", "Deny-Subnet-Without-Udr", "egress")]
    [InlineData("/providers/Microsoft.Authorization/policyDefinitions/0000", "Deploy-Private-DNS-Zones", null)]   // DINE for privatelink records, not the hub-link guardrail
    [InlineData("/providers/Microsoft.Authorization/policyDefinitions/0000", "Audit-Storage-Https", null)]
    public void Definitions_map_to_guardrails(string definition, string reference, string? rule) =>
        Assert.Equal(rule, GuardrailPolicies.RuleOf(Rule(definition, "deny", reference)));

    [Fact]
    public void A_guardrail_cell_says_how_policy_backs_it()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.PoliciesRead = true;
        snap.Inventory.PolicyRules.Add(Rule("/x/policyDefinitions/Deny-Subnet-Without-Nsg", "deny", "", "DoNotEnforce", 2));
        snap.Inventory.PolicyRules.Add(Rule("/x/policyDefinitions/Deny-PublicIP", "disabled"));
        var report = new GuardrailEvaluator(new NetworkIndex(snap.Inventory)).Run();
        string? Cell(string rule) => report.Results.Single(r => r.Rule.Id == rule).Cells.Single(c => c.SubscriptionId == SampleEstate.SubApp).Policy;
        Assert.Equal("Deny, but the assignment doesn't enforce it (DoNotEnforce): Deny-Subnet-Without-Nsg (assignment Landing zone, 2 non-compliant)", Cell("nsg"));
        Assert.Equal(GuardrailPolicies.NoPolicy, Cell("pip"));   // disabled doesn't count
    }

    [Fact]
    public void Nothing_is_said_when_policy_was_not_read()
    {
        var report = new GuardrailEvaluator(new NetworkIndex(SampleEstate.Create().Inventory)).Run();
        Assert.All(report.Results.SelectMany(r => r.Cells), c => Assert.Null(c.Policy));
    }

    [Fact]
    public void The_compliance_summary_is_an_allowed_read_and_nothing_else_under_policy_insights_is()
    {
        var path = new Uri(new Uri("https://management.azure.com"), DiscoveryService.PolicySummaryPath(SampleEstate.SubApp)).AbsolutePath;
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, path));
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, $"/subscriptions/{SampleEstate.SubApp}/providers/Microsoft.PolicyInsights/policyStates/latest/triggerEvaluation"));
        Assert.Contains("%20or%20resourceType%20eq%20", DiscoveryService.PolicySummaryPath("s"));
    }

    [Fact]
    public void A_deny_assignment_with_no_compliance_data_still_backs_its_guardrail()
    {
        // A Deny that works perfectly has nothing non-compliant and can be missing from the summary.
        const string sub = "/subscriptions/" + "11111111-1111-4111-8111-111111111111";
        var assignments = System.Text.Json.JsonDocument.Parse($$$"""
            [{"id":"{{{sub}}}/providers/Microsoft.Authorization/policyAssignments/no-pip","properties":{"displayName":"No public IPs on NICs","enforcementMode":"Default",
              "policyDefinitionId":"/providers/Microsoft.Authorization/policyDefinitions/83a86a26-fd1f-447c-b59d-e51f44264114"}},
             {"id":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Enforce-Net","properties":{"displayName":"Enforce network guardrails",
              "policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policySetDefinitions/Enforce-Guardrails-Network"}}]
            """).RootElement.EnumerateArray().ToList();
        var set = System.Text.Json.JsonDocument.Parse("""
            {"properties":{"policyDefinitions":[{"policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg","policyDefinitionReferenceId":"Deny-Subnet-Without-Nsg"}]}}
            """).RootElement;
        var summary = System.Text.Json.JsonDocument.Parse("""{"value":[{"policyAssignments":[]}]}""").RootElement;
        Assert.Equal(["/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policySetDefinitions/Enforce-Guardrails-Network"], Mappers.PolicySetIds(assignments));
        var inv = new Inventory { PoliciesRead = true };
        inv.PolicyRules.AddRange(Mappers.PolicyRules("11111111-1111-4111-8111-111111111111", summary, assignments,
            new Dictionary<string, System.Text.Json.JsonElement>(StringComparer.OrdinalIgnoreCase) { [Mappers.PolicySetIds(assignments)[0]] = set }));
        Assert.Equal("Assigned (effect not known: no compliance data): 83a86a26-fd1f-447c-b59d-e51f44264114 (assignment No public IPs on NICs)",
            GuardrailPolicies.Describe(inv, "pip", "11111111-1111-4111-8111-111111111111"));
        Assert.StartsWith("Assigned (effect not known: no compliance data): Deny-Subnet-Without-Nsg (assignment Enforce network guardrails)",
            GuardrailPolicies.Describe(inv, "nsg", "11111111-1111-4111-8111-111111111111"));
        Assert.Equal(GuardrailPolicies.NoPolicy, GuardrailPolicies.Describe(inv, "mgmt", "11111111-1111-4111-8111-111111111111"));
    }

    [Fact]
    public void A_management_group_assignment_whose_notScopes_name_the_subscription_does_not_back_it()
    {
        var assignments = System.Text.Json.JsonDocument.Parse("""
            [{"id":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Deny-Nsg","properties":{"displayName":"Subnets need an NSG",
              "notScopes":["/subscriptions/11111111-1111-4111-8111-111111111111"],
              "policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg"}}]
            """).RootElement.EnumerateArray().ToList();
        var summary = System.Text.Json.JsonDocument.Parse("""{"value":[{"policyAssignments":[]}]}""").RootElement;
        Assert.Empty(Mappers.PolicyRules("11111111-1111-4111-8111-111111111111", summary, assignments));
        Assert.Single(Mappers.PolicyRules("22222222-2222-4222-8222-222222222222", summary, assignments));
    }

    [Fact]
    public void A_notScope_on_a_management_group_above_the_subscription_leaves_it_out_once_its_ancestry_is_known()
    {
        const string Sub = "11111111-1111-4111-8111-111111111111";
        var assignments = System.Text.Json.JsonDocument.Parse("""
            [{"id":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Deny-Nsg","properties":{"displayName":"Subnets need an NSG",
              "notScopes":["/providers/Microsoft.Management/managementGroups/Sandbox", "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-lab"],
              "policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg"}}]
            """).RootElement.EnumerateArray().ToList();
        var summary = System.Text.Json.JsonDocument.Parse("""{"value":[{"policyAssignments":[]}]}""").RootElement;
        Assert.Empty(Mappers.PolicyRules(Sub, summary, assignments, managementGroups: ["sandbox", "alz"]));
        // Under another branch, or with the ancestry unknown (older snapshots), it still applies; a resource-group notScope leaves only part out.
        Assert.Single(Mappers.PolicyRules(Sub, summary, assignments, managementGroups: ["corp", "alz"]));
        Assert.Single(Mappers.PolicyRules(Sub, summary, assignments));
    }

    [Fact]
    public void The_ancestry_comes_from_the_subscription_row_in_resource_graph()
    {
        var row = System.Text.Json.JsonDocument.Parse("""
            {"id":"/subscriptions/s","type":"microsoft.resources/subscriptions","subscriptionId":"s","properties":{"managementGroupAncestorsChain":[{"name":"corp","displayName":"Corp"},{"name":"root","displayName":"Tenant Root Group"}]}}
            """).RootElement;
        Assert.Equal(["corp", "root"], Mappers.ManagementGroupChain(row));
        Assert.Contains("resourcecontainers", DiscoveryService.GraphQuery);
    }
}
