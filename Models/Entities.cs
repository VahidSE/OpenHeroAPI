namespace OpenHeroAPI.Models;

public enum UserRole
{
    Admin,
    User
}

public class AppUser
{
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public bool IsActive { get; set; } = true;
    public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    public UserRole Role { get; set; } = UserRole.Admin;
    public ICollection<ShopUser> ShopUsers { get; set; } = [];
}

public class Shop
{
    public int Id { get; set; }
    public string ShopName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    public bool IsActive { get; set; } = true;
    public ICollection<ShopUser> Users { get; set; } = [];
}

public class ShopUser
{
    public int Id { get; set; }
    public int ShopId { get; set; }
    public Shop Shop { get; set; } = null!;
    public int UserId { get; set; }
    public AppUser User { get; set; } = null!;
    public UserRole EmployeeRole { get; set; } = UserRole.User;
    public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    public bool IsActive { get; set; } = true;
    public string RegisteredBy { get; set; } = string.Empty;
}

public class Category
{
    public int Id { get; set; }
    public string CategoryName { get; set; } = string.Empty;
    public string Subcategory { get; set; } = string.Empty;
    public int ShopId { get; set; }
    public bool IsActive { get; set; } = true;
}

public class Stock
{
    public int Id { get; set; }
    public string Category { get; set; } = string.Empty;
    public string Subcategory { get; set; } = string.Empty;
    public DateTime Date { get; set; } = DateTime.UtcNow;
    public decimal Quantity { get; set; }
    public decimal CostPrice { get; set; }
    public string Brand { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public int ShopId { get; set; }
}

public class Transaction
{
    public int Id { get; set; }
    public string Category { get; set; } = string.Empty;
    public string Subcategory { get; set; } = string.Empty;
    public DateTime Date { get; set; } = DateTime.UtcNow;
    public decimal Quantity { get; set; }
    public decimal SoldPrice { get; set; }
    public string Brand { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public int ShopId { get; set; }
}
