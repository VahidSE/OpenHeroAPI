using Microsoft.EntityFrameworkCore;
using OpenHeroAPI.Models;

namespace OpenHeroAPI.Data;

// DbContext is EF Core's gateway to the database. It tracks entities and translates LINQ queries into SQL.
// The primary constructor receives the database options configured in Program.cs.
public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    // Each DbSet represents a table and allows queries such as db.Users or db.Shops.
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<Shop> Shops => Set<Shop>();
    public DbSet<ShopUser> ShopUsers => Set<ShopUser>();
    public DbSet<Category> Categories => Set<Category>();
    public DbSet<Stock> Stock => Set<Stock>();
    public DbSet<Transaction> Transactions => Set<Transaction>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // This method defines database rules that are not expressed by C# properties alone.
        modelBuilder.Entity<AppUser>().HasIndex(x => x.Username).IsUnique();
        modelBuilder.Entity<Shop>().HasIndex(x => x.ShopName).IsUnique();
        modelBuilder.Entity<ShopUser>().HasIndex(x => new { x.ShopId, x.UserId }).IsUnique();
        modelBuilder.Entity<AppUser>().Property(x => x.Role).HasConversion<string>();
        modelBuilder.Entity<ShopUser>().Property(x => x.EmployeeRole).HasConversion<string>();
        modelBuilder.Entity<ShopUser>().HasOne(x => x.Shop).WithMany(x => x.Users).HasForeignKey(x => x.ShopId).OnDelete(DeleteBehavior.Cascade);
        modelBuilder.Entity<ShopUser>().HasOne(x => x.User).WithMany(x => x.ShopUsers).HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        modelBuilder.Entity<Stock>().Property(x => x.CostPrice).HasPrecision(18, 2);
        modelBuilder.Entity<Transaction>().Property(x => x.SoldPrice).HasPrecision(18, 2);
    }
}
