using System;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace CryptoFileClient
{
    public record RemoteFile(string FileName, long Size, string FilePath);

    public record ApiResult(bool Success, string Message);

    public class SessionExpiredException : Exception
    {
        public SessionExpiredException()
            : base("Сессия истекла или недействительна. Авторизуйтесь заново (пункт 2).") { }
    }

    public class ApiClient
    {
        private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

        private readonly HttpClient _client;
        private readonly string _baseUrl;

        public string Token { get; private set; } = string.Empty;
        public string CurrentUser { get; private set; } = string.Empty;
        public bool IsAuthorized => !string.IsNullOrEmpty(Token);

        public ApiClient(string baseUrl = "http://localhost:5078")
        {
            _baseUrl = baseUrl;
            _client = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        }

        public void Logout()
        {
            Token = string.Empty;
            CurrentUser = string.Empty;
            _client.DefaultRequestHeaders.Authorization = null;
        }

        public async Task<ApiResult> RegisterAsync(string login, string password)
        {
            var json = JsonSerializer.Serialize(new { login, password });
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await _client.PostAsync($"{_baseUrl}/auth/register", content);
            return new ApiResult(response.IsSuccessStatusCode, await ReadMessageAsync(response));
        }

        public async Task<bool> LoginAsync(string login, string password)
        {
            var json = JsonSerializer.Serialize(new { login, password });
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await _client.PostAsync($"{_baseUrl}/auth/login", content);

            if (!response.IsSuccessStatusCode) return false;

            var responseString = await response.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(responseString);
            string token = doc.RootElement.GetProperty("token").GetString() ?? "";
            if (token.Length == 0) return false;

            Token = token;
            CurrentUser = login;
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
            return true;
        }

        public async Task<List<RemoteFile>> GetFilesAsync()
        {
            using var response = await _client.GetAsync($"{_baseUrl}/files");
            EnsureAuthorized(response);
            response.EnsureSuccessStatusCode();

            var json = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<List<RemoteFile>>(json, JsonOptions) ?? new List<RemoteFile>();
        }

        public async Task<ApiResult> UploadFileAsync(byte[] data, string fileName)
        {
            using var form = new MultipartFormDataContent();
            var fileContent = new ByteArrayContent(data);
            fileContent.Headers.ContentType = MediaTypeHeaderValue.Parse("application/octet-stream");
            
            form.Add(fileContent, "file", fileName);

            using var response = await _client.PostAsync($"{_baseUrl}/files", form);
            EnsureAuthorized(response);
            return new ApiResult(response.IsSuccessStatusCode, await ReadMessageAsync(response));
        }

        public async Task<byte[]?> DownloadFileAsync(string fileName)
        {
            using var response = await _client.GetAsync($"{_baseUrl}/files/download/{Uri.EscapeDataString(fileName)}");
            EnsureAuthorized(response);
            if (!response.IsSuccessStatusCode) return null;
            return await response.Content.ReadAsByteArrayAsync();
        }

        public async Task<bool> DeleteFileAsync(string fileName)
        {
            using var response = await _client.DeleteAsync($"{_baseUrl}/files/{Uri.EscapeDataString(fileName)}");
            EnsureAuthorized(response);
            return response.IsSuccessStatusCode;
        }

        private static void EnsureAuthorized(HttpResponseMessage response)
        {
            if (response.StatusCode == HttpStatusCode.Unauthorized)
                throw new SessionExpiredException();
        }

        private static async Task<string> ReadMessageAsync(HttpResponseMessage response)
        {
            string body = await response.Content.ReadAsStringAsync();
            if (body.Length > 1 && body[0] == '"')
            {
                try { return JsonSerializer.Deserialize<string>(body) ?? body; }
                catch (JsonException) { }
            }
            return body;
        }
    }
}