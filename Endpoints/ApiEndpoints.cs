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
        // All routes in this group start with /api/v1.
        // The v1 segment identifies the first public version of this API.
        var api = app.MapGroup("/api/v1");

        // Registration and login are public because a user does not have a token yet.
        api.MapPost("/auth/register", Register).AllowAnonymous().WithTags("Authentication");
        api.MapPost("/auth/login", Login).AllowAnonymous().WithTags("Authentication");

        // RequireAuthorization() protects every endpoint in this group.
        // Individual endpoints add a role requirement when necessary.
        var secured = api.MapGroup("").RequireAuthorization();
        secured.MapPost("/auth/logout", Logout).WithTags("Authentication");
        secured.MapGet("/users/me", (ClaimsPrincipal principal, AppDbContext db) =>
            db.Users.AsNoTracking().Where(x => x.Username == UserName(principal)).Select(x => new { x.Id, x.Username, x.IsActive, x.CreatedDate, x.Role }).FirstOrDefaultAsync())
            .WithTags("Users");
        secured.MapPost("/shops", CreateShop).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shops");
        secured.MapGet("/shops", GetShops).WithTags("Shops");
        secured.MapPut("/shops/{shopId:int}", UpdateShop).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shops");
        secured.MapDelete("/shops/{shopId:int}", DeleteShop).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shops");
        secured.MapPost("/shops/{shopId:int}/users", AddShopUser).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shop Users");
        secured.MapGet("/shops/{shopId:int}/users", GetShopUsers).WithTags("Shop Users");
        secured.MapPut("/shops/{shopId:int}/users/{shopUserId:int}", UpdateShopUser).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shop Users");
        secured.MapDelete("/shops/{shopId:int}/users/{shopUserId:int}", DeleteShopUser).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Shop Users");
        secured.MapPost("/shops/{shopId:int}/categories", CreateCategory).WithTags("Categories");
        secured.MapGet("/shops/{shopId:int}/categories", GetCategories).WithTags("Categories");
        secured.MapPut("/shops/{shopId:int}/categories/{categoryId:int}", UpdateCategory).WithTags("Categories");
        secured.MapDelete("/shops/{shopId:int}/categories/{categoryId:int}", DeleteCategory).WithTags("Categories");
        secured.MapPost("/shops/{shopId:int}/stock", CreateStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapGet("/shops/{shopId:int}/stock", GetStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapPut("/shops/{shopId:int}/stock/{stockId:int}", UpdateStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapDelete("/shops/{shopId:int}/stock/{stockId:int}", DeleteStock).RequireAuthorization(new AuthorizeAttribute { Roles = "Admin" }).WithTags("Stock");
        secured.MapPost("/shops/{shopId:int}/transactions", CreateTransaction).WithTags("Transactions");
        secured.MapGet("/shops/{shopId:int}/transactions", GetTransactions).WithTags("Transactions");
        secured.MapPut("/shops/{shopId:int}/transactions/{transactionId:int}", UpdateTransaction).WithTags("Transactions");
        secured.MapDelete("/shops/{shopId:int}/transactions/{transactionId:int}", DeleteTransaction).WithTags("Transactions");
        secured.MapGet("/reports/stock-summary", GetStockSummary).WithTags("Reports");
        secured.MapGet("/reports/monthly-amount-summary", GetMonthlyAmountSummary).WithTags("Reports");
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

    private static IResult Logout()
    {
        // JWTs are self-contained, so the server does not hold a session to destroy.
        // The client must remove its stored token and stop sending it with requests.
        return Results.NoContent();
    }

    private static async Task<IResult> GetStockSummary(string? shopName, string? category, string? subcategory, ClaimsPrincipal principal, AppDbContext db)
    {
        if (string.IsNullOrWhiteSpace(shopName)) return Results.BadRequest(new { message = "shopName is required." });

        var shop = await db.Shops.AsNoTracking().SingleOrDefaultAsync(x => x.ShopName == shopName.Trim() && x.IsActive);
        if (shop is null) return Results.NotFound(new { message = "Shop not found." });
        if (!await HasShopAccess(shop.Id, principal, db)) return Results.Forbid();

        // Read both sources because stock records contain purchases and transaction records contain sales.
        var stock = await db.Stock.AsNoTracking().Where(x => x.ShopId == shop.Id).ToListAsync();
        var sold = await db.Transactions.AsNoTracking().Where(x => x.ShopId == shop.Id).ToListAsync();

        var categoryFilter = category?.Trim();
        var subcategoryFilter = subcategory?.Trim();
        bool Matches(string value, string? filter) => string.IsNullOrWhiteSpace(filter) || value.Equals(filter, StringComparison.OrdinalIgnoreCase);

        var stockByCategory = stock
            .Where(x => Matches(x.Category, categoryFilter) && Matches(x.Subcategory, subcategoryFilter))
            .GroupBy(x => (x.Category, x.Subcategory))
            .ToDictionary(x => x.Key, x => x.Sum(item => item.Quantity));
        var soldByCategory = sold
            .Where(x => Matches(x.Category, categoryFilter) && Matches(x.Subcategory, subcategoryFilter))
            .GroupBy(x => (x.Category, x.Subcategory))
            .ToDictionary(x => x.Key, x => x.Sum(item => item.Quantity));

        var items = stockByCategory.Keys
            .Union(soldByCategory.Keys)
            .OrderBy(x => x.Category)
            .ThenBy(x => x.Subcategory)
            .Select(key =>
            {
                stockByCategory.TryGetValue(key, out var totalStock);
                soldByCategory.TryGetValue(key, out var totalSold);
                return new StockSummaryItem(key.Category, key.Subcategory, totalStock, totalSold, totalStock - totalSold);
            })
            .ToList();

        return Results.Ok(new StockSummaryResponse(shop.ShopName, items));
    }

    private static async Task<IResult> GetMonthlyAmountSummary(int? year, int? month, string? shopName, ClaimsPrincipal principal, AppDbContext db)
    {
        if (string.IsNullOrWhiteSpace(shopName)) return Results.BadRequest(new { message = "shopName is required." });
        if (year is <= 0) return Results.BadRequest(new { message = "year must be greater than zero." });
        if (month is < 1 or > 12) return Results.BadRequest(new { message = "month must be between 1 and 12." });

        var shop = await db.Shops.AsNoTracking().SingleOrDefaultAsync(x => x.ShopName == shopName.Trim() && x.IsActive);
        if (shop is null) return Results.NotFound(new { message = "Shop not found." });
        if (!await HasShopAccess(shop.Id, principal, db)) return Results.Forbid();

        // Earned amount comes from sales; invested amount comes from stock purchases.
        var transactions = await db.Transactions.AsNoTracking().Where(x => x.ShopId == shop.Id).ToListAsync();
        var stock = await db.Stock.AsNoTracking().Where(x => x.ShopId == shop.Id).ToListAsync();

        var earnedByMonth = transactions
            .Where(x => (!year.HasValue || x.Date.Year == year.Value) && (!month.HasValue || x.Date.Month == month.Value))
            .GroupBy(x => new { x.Date.Year, x.Date.Month })
            .ToDictionary(x => (x.Key.Year, x.Key.Month), x => x.Sum(item => item.SoldPrice));
        var investedByMonth = stock
            .Where(x => (!year.HasValue || x.Date.Year == year.Value) && (!month.HasValue || x.Date.Month == month.Value))
            .GroupBy(x => new { x.Date.Year, x.Date.Month })
            .ToDictionary(x => (x.Key.Year, x.Key.Month), x => x.Sum(item => item.CostPrice));

        var items = earnedByMonth.Keys
            .Union(investedByMonth.Keys)
            .OrderBy(x => x.Year)
            .ThenBy(x => x.Month)
            .Select(key =>
            {
                earnedByMonth.TryGetValue(key, out var earned);
                investedByMonth.TryGetValue(key, out var invested);
                return new MonthlyAmountSummaryItem(key.Year, key.Month, earned, invested);
            })
            .ToList();

        return Results.Ok(new MonthlyAmountSummaryResponse(shop.ShopName, items));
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

    private static async Task<IResult> UpdateShop(int shopId, UpdateShopRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        var shop = await db.Shops.SingleOrDefaultAsync(x => x.Id == shopId && x.Username == UserName(principal));
        if (shop is null) return Results.NotFound(new { message = "Shop not found." });
        if (string.IsNullOrWhiteSpace(request.ShopName)) return Results.BadRequest(new { message = "Shop name is required." });
        if (await db.Shops.AnyAsync(x => x.Id != shopId && x.ShopName == request.ShopName.Trim())) return Results.Conflict(new { message = "Shop name already exists." });
        shop.ShopName = request.ShopName.Trim();
        shop.IsActive = request.IsActive;
        await db.SaveChangesAsync();
        return Results.Ok(shop);
    }

    private static async Task<IResult> DeleteShop(int shopId, ClaimsPrincipal principal, AppDbContext db)
    {
        var shop = await db.Shops.SingleOrDefaultAsync(x => x.Id == shopId && x.Username == UserName(principal));
        if (shop is null) return Results.NotFound(new { message = "Shop not found." });
        shop.IsActive = false;
        await db.SaveChangesAsync();
        return Results.NoContent();
    }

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

    private static async Task<IResult> UpdateShopUser(int shopId, int shopUserId, UpdateShopUserRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var membership = await db.ShopUsers.SingleOrDefaultAsync(x => x.Id == shopUserId && x.ShopId == shopId);
        if (membership is null) return Results.NotFound(new { message = "Shop user not found." });
        membership.EmployeeRole = request.Role ?? UserRole.User;
        membership.IsActive = request.IsActive;
        await db.SaveChangesAsync();
        return Results.Ok(new { membership.Id, membership.UserId, membership.EmployeeRole, membership.IsActive });
    }

    private static async Task<IResult> DeleteShopUser(int shopId, int shopUserId, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var membership = await db.ShopUsers.SingleOrDefaultAsync(x => x.Id == shopUserId && x.ShopId == shopId);
        if (membership is null) return Results.NotFound(new { message = "Shop user not found." });
        membership.IsActive = false;
        await db.SaveChangesAsync();
        return Results.NoContent();
    }

    private static async Task<IResult> CreateCategory(int shopId, CategoryRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        if (string.IsNullOrWhiteSpace(request.CategoryName)) return Results.BadRequest(new { message = "Category is required." });
        var category = new Category { ShopId = shopId, CategoryName = request.CategoryName.Trim(), Subcategory = request.Subcategory?.Trim() ?? "" };
        db.Categories.Add(category);
        await db.SaveChangesAsync();
        return Results.Created($"/api/categories/{category.Id}", category);
    }

    private static async Task<IResult> GetCategories(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await HasShopAccess(shopId, principal, db) ? Results.Ok(await db.Categories.AsNoTracking().Where(x => x.ShopId == shopId && x.IsActive).ToListAsync()) : Results.Forbid();

    private static async Task<IResult> UpdateCategory(int shopId, int categoryId, CategoryRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var category = await db.Categories.SingleOrDefaultAsync(x => x.Id == categoryId && x.ShopId == shopId);
        if (category is null) return Results.NotFound(new { message = "Category not found." });
        if (string.IsNullOrWhiteSpace(request.CategoryName)) return Results.BadRequest(new { message = "Category is required." });
        category.CategoryName = request.CategoryName.Trim();
        category.Subcategory = request.Subcategory?.Trim() ?? "";
        category.IsActive = true;
        await db.SaveChangesAsync();
        return Results.Ok(category);
    }

    private static async Task<IResult> DeleteCategory(int shopId, int categoryId, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var category = await db.Categories.SingleOrDefaultAsync(x => x.Id == categoryId && x.ShopId == shopId);
        if (category is null) return Results.NotFound(new { message = "Category not found." });
        category.IsActive = false;
        await db.SaveChangesAsync();
        return Results.NoContent();
    }

    private static async Task<IResult> CreateStock(int shopId, StockRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var stock = new Stock { ShopId = shopId, Category = request.Category, Subcategory = request.Subcategory, Date = request.Date ?? DateTime.UtcNow, Quantity = request.Quantity, CostPrice = request.CostPrice, Brand = request.Brand, Username = UserName(principal) };
        db.Stock.Add(stock);
        await db.SaveChangesAsync();
        return Results.Created($"/api/stock/{stock.Id}", stock);
    }

    private static async Task<IResult> GetStock(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await IsShopOwner(shopId, principal, db) ? Results.Ok(await db.Stock.AsNoTracking().Where(x => x.ShopId == shopId).ToListAsync()) : Results.Forbid();

    private static async Task<IResult> UpdateStock(int shopId, int stockId, StockRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var stock = await db.Stock.SingleOrDefaultAsync(x => x.Id == stockId && x.ShopId == shopId);
        if (stock is null) return Results.NotFound(new { message = "Stock entry not found." });
        stock.Category = request.Category; stock.Subcategory = request.Subcategory; stock.Date = request.Date ?? stock.Date;
        stock.Quantity = request.Quantity; stock.CostPrice = request.CostPrice; stock.Brand = request.Brand;
        await db.SaveChangesAsync();
        return Results.Ok(stock);
    }

    private static async Task<IResult> DeleteStock(int shopId, int stockId, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await IsShopOwner(shopId, principal, db)) return Results.Forbid();
        var stock = await db.Stock.SingleOrDefaultAsync(x => x.Id == stockId && x.ShopId == shopId);
        if (stock is null) return Results.NotFound(new { message = "Stock entry not found." });
        db.Stock.Remove(stock);
        await db.SaveChangesAsync();
        return Results.NoContent();
    }

    private static async Task<IResult> CreateTransaction(int shopId, TransactionRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var item = new Transaction { ShopId = shopId, Category = request.Category, Subcategory = request.Subcategory, Date = request.Date ?? DateTime.UtcNow, Quantity = request.Quantity, SoldPrice = request.SoldPrice, Brand = request.Brand, Username = UserName(principal) };
        db.Transactions.Add(item);
        await db.SaveChangesAsync();
        return Results.Created($"/api/transactions/{item.Id}", item);
    }

    private static async Task<IResult> GetTransactions(int shopId, ClaimsPrincipal principal, AppDbContext db) =>
        await HasShopAccess(shopId, principal, db) ? Results.Ok(await db.Transactions.AsNoTracking().Where(x => x.ShopId == shopId).ToListAsync()) : Results.Forbid();

    private static async Task<IResult> UpdateTransaction(int shopId, int transactionId, TransactionRequest request, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var item = await db.Transactions.SingleOrDefaultAsync(x => x.Id == transactionId && x.ShopId == shopId);
        if (item is null) return Results.NotFound(new { message = "Transaction not found." });
        item.Category = request.Category; item.Subcategory = request.Subcategory; item.Date = request.Date ?? item.Date;
        item.Quantity = request.Quantity; item.SoldPrice = request.SoldPrice; item.Brand = request.Brand;
        await db.SaveChangesAsync();
        return Results.Ok(item);
    }

    private static async Task<IResult> DeleteTransaction(int shopId, int transactionId, ClaimsPrincipal principal, AppDbContext db)
    {
        if (!await HasShopAccess(shopId, principal, db)) return Results.Forbid();
        var item = await db.Transactions.SingleOrDefaultAsync(x => x.Id == transactionId && x.ShopId == shopId);
        if (item is null) return Results.NotFound(new { message = "Transaction not found." });
        db.Transactions.Remove(item);
        await db.SaveChangesAsync();
        return Results.NoContent();
    }

    // ClaimsPrincipal represents the currently authenticated JWT user.
    // The username was added to the token as the ClaimTypes.Name claim.
    private static string UserName(ClaimsPrincipal principal) => principal.FindFirstValue(ClaimTypes.Name)!;
    private static Task<bool> IsShopOwner(int shopId, ClaimsPrincipal p, AppDbContext db) => db.Shops.AnyAsync(x => x.Id == shopId && x.IsActive && x.Username == UserName(p));
    private static Task<bool> HasShopAccess(int shopId, ClaimsPrincipal p, AppDbContext db) => db.Shops.AnyAsync(x => x.Id == shopId && x.IsActive && (x.Username == UserName(p) || db.ShopUsers.Any(u => u.ShopId == x.Id && u.User.Username == UserName(p) && u.IsActive)));
}
