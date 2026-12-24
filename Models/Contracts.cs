namespace OpenHeroAPI.Models;

// A record is a compact type intended mainly for holding data.
// These records are request/response models (DTOs) used by the API endpoints.
// The constructor parameters automatically become init-only properties.
public record RegisterRequest(string Username, string Password, UserRole? Role);
public record LoginRequest(string Username, string Password);
public record CreateShopRequest(string ShopName);
public record UpdateShopRequest(string ShopName, bool IsActive);
public record AddShopUserRequest(string Username, string Password, UserRole? Role);
public record UpdateShopUserRequest(UserRole? Role, bool IsActive);
public record CategoryRequest(string CategoryName, string Subcategory);
public record StockRequest(string Category, string Subcategory, DateTime? Date, decimal Quantity, decimal CostPrice, string Brand);
public record TransactionRequest(string Category, string Subcategory, DateTime? Date, decimal Quantity, decimal SoldPrice, string Brand);
public record StockSummaryItem(string Category, string Subcategory, decimal TotalStock, decimal TotalSold, decimal RemainingStock);
public record StockSummaryResponse(string ShopName, IReadOnlyList<StockSummaryItem> Items);
public record MonthlyAmountSummaryItem(int Year, int Month, decimal TotalAmountEarned, decimal TotalAmountInvested);
public record MonthlyAmountSummaryResponse(string ShopName, IReadOnlyList<MonthlyAmountSummaryItem> Items);

// This record is returned after a successful login.
// The client sends Token in the Authorization header for protected endpoints.
public record LoginResponse(string Token, DateTime ExpiresAt, string Username, UserRole Role);
