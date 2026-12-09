using System;
using System.Text.Json;

namespace CryptoFileServer
{
    public record RegisterRequest(string Login, string Password);
    public record LoginRequest(string Login, string Password);

    public class UserStore
    {
        private readonly object _lock = new();
        private readonly string _path = Path.Combine(Directory.GetCurrentDirectory(), "users.json");
        private readonly Dictionary<string, string> _users = new(StringComparer.OrdinalIgnoreCase);

        public UserStore()
        {
            try
            {
                if (File.Exists(_path))
                {
                    var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_path));
                    if (loaded != null)
                        foreach (var kv in loaded) _users[kv.Key] = kv.Value;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка загрузки пользователей: {ex.Message}");
            }
        }

        public bool TryGet(string login, out string hash)
        {
            lock (_lock)
            {
                if (_users.TryGetValue(login, out var h)) { 
                    hash = h; 
                    return true; 
                }
                hash = string.Empty;
                return false;
            }
        }

        public bool TryAdd(string login, string hash)
        {
            lock (_lock)
            {
                if (_users.ContainsKey(login)) return false;
                _users[login] = hash;
                File.WriteAllText(_path, JsonSerializer.Serialize(_users));
                return true;
            }
        }
    }

    public class FileRecord
    {
        public string FileName { get; set; } = string.Empty;
        public long Size { get; set; }
        public string FilePath { get; set; } = string.Empty;
    }
}