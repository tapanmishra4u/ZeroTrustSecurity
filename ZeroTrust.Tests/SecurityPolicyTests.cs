using System.Net;
using System.Security.Claims;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

using Moq;

using Xunit;

using ZeroTrust.API.Authorization;

namespace ZeroTrust.Tests;

public class SecurityPolicyTests
{
    [Fact]
    public async Task TrustedIpHandler_ShouldSucceed_WhenIpIsLocalhost()
    {
        // Arrange
        var httpContextMock = new Mock<HttpContext>();
        httpContextMock.Setup(x => x.Connection.RemoteIpAddress).Returns(IPAddress.Parse("127.0.0.1"));

        var accessorMock = new Mock<IHttpContextAccessor>();
        accessorMock.Setup(x => x.HttpContext).Returns(httpContextMock.Object);

        var handler = new TrustedIpHandler(accessorMock.Object);
        var requirement = new TrustedIpRequirement();

        var context = new AuthorizationHandlerContext(
            new[] { requirement },
            new ClaimsPrincipal(),
            null);

        // Act
        await handler.HandleAsync(context);

        // Assert
        Assert.True(context.HasSucceeded);
    }

    [Fact]
    public async Task TrustedIpHandler_ShouldFail_WhenIpIsExternal()
    {
        // Arrange
        var httpContextMock = new Mock<HttpContext>();
        httpContextMock.Setup(x => x.Connection.RemoteIpAddress).Returns(IPAddress.Parse("192.168.1.100"));

        var accessorMock = new Mock<IHttpContextAccessor>();
        accessorMock.Setup(x => x.HttpContext).Returns(httpContextMock.Object);

        var handler = new TrustedIpHandler(accessorMock.Object);
        var requirement = new TrustedIpRequirement();

        var context = new AuthorizationHandlerContext(
            new[] { requirement },
            new ClaimsPrincipal(),
            null);

        // Act
        await handler.HandleAsync(context);

        // Assert
        Assert.False(context.HasSucceeded);
    }
}
