using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace ZeroTrust.API.Controllers;

[ApiController]
[Route("api/[controller]")]
public class SecureDataController : ControllerBase
{
    [HttpGet("{ownerId}")]
    [Authorize(Policy = "AdvancedSecurePolicy")]
    public IActionResult GetSensitiveInfo(string ownerId)
    {
        // The policy ensures:
        // 1. User is authenticated
        // 2. User is the owner of this data (ownerId matches their sub claim)
        // 3. User is accessing from a trusted IP address

        return Ok(new
        {
            message = "Access Granted: You have satisfied the Zero-Trust policy.",
            data = "This is highly classified enterprise information.",
            requestedFor = ownerId,
            timestamp = DateTime.UtcNow
        });
    }
}
