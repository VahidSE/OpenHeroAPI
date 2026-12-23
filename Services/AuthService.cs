using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using OpenHeroAPI.Models;

namespace OpenHeroAPI.Services;

// An interface describes the service contract. It makes the authentication logic easy to replace or test.
public interface IAuthService
{
    LoginResponse CreateToken(AppUser user);
}

// This is a primary constructor: configuration is declared directly on the class.
// ASP.NET Core injects IConfiguration when it creates AuthService.
public class AuthService(IConfiguration configuration) : IAuthService
{
    public LoginResponse CreateToken(AppUser user)
    {
        var section = configuration.GetSection("Jwt");
        var expires = DateTime.UtcNow.AddMinutes(section.GetValue("ExpirationMinutes", 120));
        // Claims are small pieces of information stored inside the signed JWT.
        // They are available later through HttpContext.User or ClaimsPrincipal.
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role.ToString())
        };
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(section["Key"]!));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(section["Issuer"], section["Audience"], claims, expires: expires, signingCredentials: credentials);
        return new LoginResponse(new JwtSecurityTokenHandler().WriteToken(token), expires, user.Username, user.Role);
    }
}
