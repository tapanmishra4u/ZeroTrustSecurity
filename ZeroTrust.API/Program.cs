using System.Text;
using System.Threading.RateLimiting;

using Asp.Versioning;

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;

using ZeroTrust.API.Authorization;

var builder = WebApplication.CreateBuilder(args);

// 0. Sovereign Health & Versioning (Author: Tapan Mishra)
builder.Services.AddHealthChecks();
builder.Services.AddApiVersioning(options =>
{
    options.DefaultApiVersion = new ApiVersion(1, 0);
    options.AssumeDefaultVersionWhenUnspecified = true;
    options.ReportApiVersions = true;
    options.ApiVersionReader = new UrlSegmentApiVersionReader();
}).AddApiExplorer(options =>
{
    options.GroupNameFormat = "'v'VVV";
    options.SubstituteApiVersionInUrl = true;
});

// 1. JWT Authentication Setup (Author: Tapan Mishra)
var jwtSettings = builder.Configuration.GetSection("Jwt");
var keyString = jwtSettings["Key"];

if (string.IsNullOrEmpty(keyString))
{
    throw new InvalidOperationException("CRITICAL SECURITY FAILURE: JWT Key is missing from configuration. Use 'dotnet user-secrets' or Env Vars.");
}

var key = Encoding.UTF8.GetBytes(keyString);

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtSettings["Issuer"],
            ValidAudience = jwtSettings["Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(key)
        };
    });

// 2. Policy-Based Authorization
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdvancedSecurePolicy", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.Requirements.Add(new ResourceOwnerRequirement());
        policy.Requirements.Add(new TrustedIpRequirement());
    });
});

builder.Services.AddSingleton<IAuthorizationHandler, ResourceOwnerHandler>();
builder.Services.AddSingleton<IAuthorizationHandler, TrustedIpHandler>();
builder.Services.AddHttpContextAccessor();

// 3. Rate Limiting
builder.Services.AddRateLimiter(options =>
{
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.User.Identity?.Name ?? httpContext.Request.Headers.Host.ToString(),
            factory: partition => new FixedWindowRateLimiterOptions
            {
                AutoReplenishment = true,
                PermitLimit = 10,
                QueueLimit = 0,
                Window = TimeSpan.FromSeconds(60)
            }));

    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
});

builder.Services.AddControllers();
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer((document, context, cancellationToken) =>
    {
        document.Info.Title = "Zero-Trust Security Mesh - Architecture by Tapan Mishra";
        document.Info.Version = "v1.0";
        document.Info.Description = "Policy-based authorization and cryptographic identity mesh for mission-critical sovereign systems.";
        return Task.CompletedTask;
    });
});

var app = builder.Build();

app.MapHealthChecks("/health");

// 4. Security Headers
app.UseSecurityHeaders(new HeaderPolicyCollection()
    .AddDefaultSecurityHeaders()
    .AddCustomHeader("X-Content-Type-Options", "nosniff")
    .AddCustomHeader("X-Frame-Options", "DENY")
    .AddCustomHeader("Content-Security-Policy", "default-src 'self'")
    .RemoveServerHeader());

app.UseRateLimiter();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();
