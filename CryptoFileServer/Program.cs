using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using CryptoFileServer;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = null);
builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = long.MaxValue);

var jwtKey = "SUPER_VERY_SECRET_KEY_1234567890";
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey))
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddSingleton<PasswordHasher<string>>();
builder.Services.AddSingleton<UserStore>();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

var loginRegex = new Regex("^[a-z0-9_]{3,32}$", RegexOptions.Compiled);
var storageRoot = Path.Combine(Directory.GetCurrentDirectory(), "Storage");


string? UserFolder(ClaimsPrincipal user)
{
    var login = user.Identity?.Name;
    if (string.IsNullOrEmpty(login) || !loginRegex.IsMatch(login)) return null;
    return Path.Combine(storageRoot, login);
}

string? SafeName(string? name)
{
    if (string.IsNullOrWhiteSpace(name)) return null;
    var n = Path.GetFileName(name.Replace('\\', '/'));
    if (string.IsNullOrWhiteSpace(n) || n == "." || n == "..") return null;
    if (n.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return null;
    return n;
}


var authApi = app.MapGroup("/auth");
var filesApi = app.MapGroup("/files").RequireAuthorization();


authApi.MapPost("/register", (RegisterRequest req, UserStore store, PasswordHasher<string> hasher) =>
{
    var login = (req.Login ?? "").Trim().ToLowerInvariant();
    if (!loginRegex.IsMatch(login))
        return Results.BadRequest("Логин: 3-32 символа, только латиница, цифры и '_'");
    if (string.IsNullOrEmpty(req.Password) || req.Password.Length < 6)
        return Results.BadRequest("Пароль должен быть не менее 6 символов");

    var hash = hasher.HashPassword(login, req.Password);
    if (!store.TryAdd(login, hash))
        return Results.BadRequest("Пользователь с таким логином уже существует");

    return Results.Ok("Пользователь успешно зарегистрирован");
});


authApi.MapPost("/login", (LoginRequest req, UserStore store, PasswordHasher<string> hasher) =>
{
    var login = (req.Login ?? "").Trim().ToLowerInvariant();
    if (!store.TryGet(login, out var storedHash))
        return Results.Unauthorized();

    var result = hasher.VerifyHashedPassword(login, storedHash, req.Password ?? "");
    if (result == PasswordVerificationResult.Failed)
        return Results.Unauthorized();

    var tokenHandler = new JwtSecurityTokenHandler();
    var key = Encoding.UTF8.GetBytes(jwtKey);
    var tokenDescriptor = new SecurityTokenDescriptor
    {
        Subject = new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, login) }),
        Expires = DateTime.UtcNow.AddHours(1),
        SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
    };
    var token = tokenHandler.CreateToken(tokenDescriptor);
    return Results.Ok(new { Token = tokenHandler.WriteToken(token) });
});


filesApi.MapPost("/", async (HttpRequest request, ClaimsPrincipal user) =>
{
    var folder = UserFolder(user);
    if (folder == null) return Results.Unauthorized();
    if (!request.HasFormContentType) return Results.BadRequest("Запрос должен быть multipart/form-data");

    var form = await request.ReadFormAsync();
    var file = form.Files.GetFile("file");
    if (file == null || file.Length == 0) return Results.BadRequest("Файл не передан");

    var name = SafeName(file.FileName);
    if (name == null) return Results.BadRequest("Недопустимое имя файла");

    Directory.CreateDirectory(folder);
    var filePath = Path.Combine(folder, name);
    if (File.Exists(filePath))
        return Results.Conflict("Файл с таким именем уже есть на сервере. Удалите его и загрузите заново.");

    await using (var stream = new FileStream(filePath, FileMode.CreateNew))
    {
        await file.CopyToAsync(stream);
    }
    return Results.Ok($"Файл {name} успешно загружен");
});


filesApi.MapGet("/", (ClaimsPrincipal user) =>
{
    var folder = UserFolder(user);
    if (folder == null) return Results.Unauthorized();
    var login = user.Identity!.Name!;
    if (!Directory.Exists(folder)) return Results.Ok(new List<FileRecord>());

    var files = new DirectoryInfo(folder).GetFiles()
        .OrderBy(f => f.Name)
        .Select(f => new FileRecord { FileName = f.Name, Size = f.Length, FilePath = $"/{login}/{f.Name}" })
        // .Select(f => new FileRecord { FileName = f.Name, Size = f.Length, FilePath = f.FullName })
        .ToList();
    return Results.Ok(files);
});


filesApi.MapGet("/download/{fileName}", (string fileName, ClaimsPrincipal user) =>
{
    var folder = UserFolder(user);
    var name = SafeName(fileName);
    if (folder == null) return Results.Unauthorized();
    if (name == null) return Results.BadRequest("Недопустимое имя файла");

    var filePath = Path.Combine(folder, name);
    if (!File.Exists(filePath)) return Results.NotFound("Файл не найден");

    return Results.File(filePath, "application/octet-stream", name);
});


filesApi.MapDelete("/{fileName}", (string fileName, ClaimsPrincipal user) =>
{
    var folder = UserFolder(user);
    var name = SafeName(fileName);
    if (folder == null) return Results.Unauthorized();
    if (name == null) return Results.BadRequest("Недопустимое имя файла");

    var filePath = Path.Combine(folder, name);
    if (!File.Exists(filePath)) return Results.NotFound("Файл не найден");

    File.Delete(filePath);
    return Results.Ok("Файл удален");
});

app.Run();