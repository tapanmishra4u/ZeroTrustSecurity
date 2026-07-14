using System.Security.Claims;

using Microsoft.AspNetCore.Authorization;

namespace ZeroTrust.API.Authorization;

public class ResourceOwnerRequirement : IAuthorizationRequirement { }

public class ResourceOwnerHandler : AuthorizationHandler<ResourceOwnerRequirement, string>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, ResourceOwnerRequirement requirement, string resourceOwnerId)
    {
        var userId = context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (userId == resourceOwnerId)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class TrustedIpRequirement : IAuthorizationRequirement { }

public class TrustedIpHandler : AuthorizationHandler<TrustedIpRequirement>
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private static readonly List<string> TrustedIps = new() { "127.0.0.1", "::1" };

    public TrustedIpHandler(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, TrustedIpRequirement requirement)
    {
        var remoteIp = _httpContextAccessor.HttpContext?.Connection.RemoteIpAddress?.ToString();

        if (remoteIp != null && TrustedIps.Contains(remoteIp))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
