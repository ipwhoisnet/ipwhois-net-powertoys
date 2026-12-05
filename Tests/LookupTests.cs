using System.Net;
using System.Text.Json;
using Community.PowerToys.Run.Plugin.IPWhois;
using Xunit;

public class LookupTests
{
    [Theory]
    [InlineData(" https://Example.com/a?b=1 ", "example.com")]
    [InlineData("8.8.8.8", "8.8.8.8")]
    [InlineData("[2a00:1450::1]", "2a00:1450::1")]
    [InlineData("example.com:443", "example.com")]
    [InlineData("not a host", "")]
    [InlineData("1.2.3", "")]
    public void CleansQueries(string input, string expected) => Assert.Equal(expected, Lookup.Clean(input));

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("10.0.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("2001:db8::1", false)]
    public void KnowsPublicAddresses(string ip, bool expected) => Assert.Equal(expected, Lookup.IsPublic(IPAddress.Parse(ip)));

    [Fact]
    public void DescribesAnswer()
    {
        using var doc = JsonDocument.Parse("""{"ip":"8.8.8.8","asn":15169,"isp":"Google","type":"hosting","city":null,"region":"California","country":"United States"}""");
        var r = Lookup.Describe("dns.google", doc.RootElement, false, null);
        Assert.Equal("dns.google → 8.8.8.8", r.Title);
        Assert.Equal("Google · AS15169 · Hosting", r.Network);
        Assert.Equal("California, United States · Not blacklisted", r.Place);
        Assert.Equal("https://ipwhois.net/domain/dns.google", r.ReportUrl);
    }
}
