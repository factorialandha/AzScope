using System.Net;
using AzScope.Core.Discovery;
using Xunit;

namespace AzScope.Core.Tests;

public class GraphQuotaTests
{
    [Fact]
    public async Task Waits_for_the_quota_window_only_before_resource_graph_calls()
    {
        var waits = new List<TimeSpan>();
        var handler = new GraphQuotaHandler((t, _) => { waits.Add(t); return Task.CompletedTask; }) { InnerHandler = new Spent() };
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://management.azure.com") };

        (await http.PostAsync("/providers/Microsoft.ResourceGraph/resources?api-version=x", null)).Dispose();
        Assert.Empty(waits);                                       // first call: nothing known yet
        (await http.GetAsync("/subscriptions/s/providers/Microsoft.Network/virtualNetworks?api-version=x")).Dispose();
        Assert.Empty(waits);                                       // other ARM calls are not held up
        (await http.PostAsync("/providers/Microsoft.ResourceGraph/resources?api-version=x", null)).Dispose();
        var w = Assert.Single(waits);                              // quota spent: wait for the reset
        Assert.InRange(w, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(5));
    }

    private sealed class Spent : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            if (req.RequestUri!.AbsolutePath.Contains("ResourceGraph"))
            {
                r.Headers.Add("x-ms-user-quota-remaining", "0");
                r.Headers.Add("x-ms-user-quota-resets-after", "00:00:05");
            }
            return Task.FromResult(r);
        }
    }
}
