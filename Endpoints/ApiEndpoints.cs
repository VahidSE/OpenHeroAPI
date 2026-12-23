using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenHeroAPI.Data;
using OpenHeroAPI.Models;
using OpenHeroAPI.Services;

namespace OpenHeroAPI.Endpoints;

public static class ApiEndpoints
{
    // Extension methods let us keep endpoint definitions out of Program.cs.
    // Calling app.MapApi() in Program.cs executes this method and registers all routes.
    public static void MapApi(this WebApplication app)
    {
        // All routes in this group start with /api.
        var api = app.MapGroup("/api");

        // Registration and login are public because a user does not have a token yet.
        api.MapPost("/auth/register", Register).AllowAnonymous().WithTags("Authentication");
        api.MapPost("/auth/login", Login).AllowAnonymous().WithTags("Authentication");

        // RequireAuthorization() protects every endpoint in this group.
        // Individual endpoints add a role requirement when necessary.
        var secured = api.MapGroup("").RequireAuthorization();
        secured.MapGet("/users/me", (ClaimsPrincipal principal, AppDbContext db) =>
            db.Users.AsNoTracking().Where(x => x.Username == UserName(principal)).Select(x => new { x.Id, x.Username, x.IsActive, x.CreatedDate, x.Role }).FirstOrDefaultAsync())
            .WithTags("Users");
        secured.MapPost("/shops", CreateShop).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shops");
        secured.MapGet("/shops", GetShops).WithTags("Shops");
        secured.MapPost("/shops/{shopId:int}/users", AddShopUser).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shop Users");
        secured.MapGet("/shops/{shopId:int}/users", GetShopUsers).WithTags("Shop Users");
        secured.MapPost("/shops/{shopId:int}/categories", CreateCategory).WithTags("Categories");
        secured.MapGet("/shops/{shopId:int}/categories", GetCategories).WithTags("Categories");
        secured.MapPost("/shops/{shopId:int}/stock", CreateStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapGet("/shops/{shopId:int}/stock", GetStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapPost("/shops/{shopId:int}/transactions", CreateTransaction).WithTags("Transactions");
        secured.MapGet("/shops/{shopId:int}/transactions", GetTransactions).WithTags("Transactions");
    }

    // Minimal APIs use dependency injection by adding services as method parameters.
    // ASP.NET Core supplies request models, the database context, password hasher, and logger.
    private static async Task<IResult> Register(RegisterRequest request, AppDbContext db, IPasswordHasher<AppUser> hasher, ILogger<Program> logger)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < 6)
            return Results.BadRequest(new { message = "Username is required and password must contain at least 6 characters." });
        var username = request.Username.Trim();
        if (await db.Users.AnyAsync(x => x.Username == username)) return Results.Conflict(new { message = "Username already exists." });
        var user = new AppUser { Username = username, Role = request.Role ?? UserRole.Admin };
        user.PasswordHash = hasher.HashPassword(user, request.Password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        logger.LogInformation("Registered user {Username} with role {Role}", user.Username, user.Role);
        return Results.Created($"/api/users/{user.Id}", new { user.Id, user.Username, user.Role, user.CreatedDate });
    }

    private static async Task<IResult> Login(LoginRequest request, AppDbContext db, IPasswordHasher<AppUser> hasher, IAuthService auth, ILogger<Program> logger)
    {
        var user = await db.Users.SingleOrDefaultAsync(x => x.Username == request.Username.Trim());
        if (user is null || !user.IsActive || hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
        {
            logger.LogWarning("Failed login attempt for {Username}", request.Username);
            return Results.Unauthorized();
        }
        logger.LogInformation("User {Username} logged in", user.Username);
        return Results.Ok(auth.CreateToken(user));
    }

    private static async Task<IResult> CreateShop(CreateShopRequest request, ClaimsPrincipal principal, AppDbContext db, ILogger<Program> logger)
    {
        if (string.IsNullOrWhiteSpace(request.ShopName)) return Results.BadRequest(new { message = "Shop name is required." });
        if (await db.Shops.AnyAsync(x => x.ShopName == request.ShopName.Trim())) return Results.Conflict(new { message = "Shop name already exists." });
        var shop = new Shop { ShopName = request.ShopName.Trim(), Username = UserName(principal) };
        db.Shops.Add(shop);
        await db.SaveChangesAsync();
        logger.LogInformation("Shop {ShopName} created by {Username}", shop.ShopName, shop.Username);
        return Results.Created($"/api/shops/{shop.Id}", shop);
    }

    private static async Task<IResult> GetShops(ClaimsPrincipal principal, AppDbContext db) =>
        Results.Ok(await db.Shops.AsNoTracking().Where(x => x.Username == UserName(principal) || db.ShopUsers.Any(u => u.ShopId == x.Id && u.User.Username == UserName(principal) && u.IsActive)).ToListAsync());

    private static async Task<IResult> AddShopUser(int shopId, AddShopUserRequest request, ClaimsPrincipal principal, AppDbContext db, IPasswordHasher<AppUser> hasher, ILogger<Program> logger)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var shop = await db.Shops.FindAsync(shopId);
        if (shop is null || !shop.IsActive) return Results.NotFound(new { message = "Shop not found." });
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < 6) return Results.BadRequest(new { message = "Valid username and password are required." });
        var username = request.Username.Trim();
        var user = await db.Users.SingleOrDefaultAsync(x => x.Username == username);
        if (user is null)
        {
            user = new AppUser { Username = username, Role = UserRole.User };
            user.PasswordHash = hasher.HashPassword(user, request.Password);
            db.Users.Add(user);
            await db.SaveChangesAsync();
        }
        if (await db.ShopUsers.AnyAsync(x => x.ShopId == shopId && x.UserId == user.Id)) return Results.Conflict(new { message = "User is already assigned to this shop." });
        var membership = new ShopUser { ShopId = shopId, UserId = user.Id, EmployeeRole = request.Role ?? UserRole.User, RegisteredBy = UserName(principal) };
        db.ShopUsers.Add(membership);
        await db.SaveChangesAsync();
        logger.LogInformation("User {Username} added to shop {ShopId}", username, shopId);
        return Results.Created($"/api/shops/{shopId}/users/{membership.Id}", new { membership.Id, username, membership.EmployeeRole, membership.CreatedDate });
    }

    private static async Task<IResult> GetShopUsers(int shopId, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        return Results.Ok(await db.ShopUsers.AsNoTracking().Where(x => x.ShopId == shopId && x.IsActive).Select(x => new { x.Id, x.UserId, Username = x.User.Username, x.EmployeeRole, x.CreatedDate, x.RegisteredBy }).ToListAsync());
    }

    private static async Task<IResult> CreateCategory(int shopId, CategoryRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        if (string.IsNullOrWhiteSpace(request.CategoryName)) return Results.BadRequest(new { message = "Category is required." });
        var category = new Category { ShopId = shopId, CategoryName = request.CategoryName.Trim(), Subcategory = request.Subcategory?.Trim() ?? "" };
        db.Categories.Add(category); await db.SaveChangesAsync(); return Results.Created($"/api/categories/{category.Id}", category);
    }

    private static async Task<IResult> GetCategories(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await HasShopAccess(shopId, principal, db) ? Results.Ok(await db.Categories.AsNoTracking().Where(x => x.ShopId == shopId && x.IsActive).ToListAsync()) : Results.Forbid();

    private static async Task<IResult> CreateStock(int shopId, StockRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var stock = new Stock { ShopId = shopId, Category = request.Category, Subcategory = request.Subcategory, Date = request.Date ?? DateTime.UtcNow, Quantity = request.Quantity, CostPrice = request.CostPrice, Brand = request.Brand, Username = UserName(principal) };
        db.Stock.Add(stock); await db.SaveChangesAsync(); return Results.Created($"/api/stock/{stock.Id}", stock);
    }

    private static async Task<IResult> GetStock(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await IsShopOwner(shopId, principal, db) ? Results.Ok(await db.Stock.AsNoTracking().Where(x => x.ShopId == shopId).ToListAsync()) : Results.Forbid();

    private static async Task<IResult> CreateTransaction(int shopId, TransactionRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var item = new Transaction { ShopId = shopId, Category = request.Category, Subcategory = request.Subcategory, Date = request.Date ?? DateTime.UtcNow, Quantity = request.Quantity, SoldPrice = request.SoldPrice, Brand = request.Brand, Username = UserName(principal) };
        db.Transactions.Add(item); await db.SaveChangesAsync(); return Results.Created($"/api/transactions/{item.Id}", item);
    }

    private static async Task<IResult> GetTransactions(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await HasShopAccess(shopId, principal, db) ? Results.Ok(await db.Transactions.AsNoTracking().Where(x => x.ShopId == shopId).ToListAsync()) : Results.Forbid();

    // ClaimsPrincipal represents the currently authenticated JWT user.
    // The username was added to the token as the ClaimTypes.Name claim.
    private static string UserName(ClaimsPrincipal principal) => principal.FindFirstValue(ClaimTypes.Name)!;
    private static Task<bool> IsShopOwner(int shopId, ClaimsPrincipal p, AppDbContext db) => db.Shops.AnyAsync(x => x.Id == shopId && x.IsActive && x.Username == UserName(p));
    private static Task<bool> HasShopAccess(int shopId, ClaimsPrincipal p, AppDbContext db) => db.Shops.AnyAsync(x => x.Id == shopId && x.IsActive && (x.Username == UserName(p) || db.ShopUsers.Any(u => u.ShopId == x.Id && u.User.Username == UserName(p) && u.IsActive)));
}
