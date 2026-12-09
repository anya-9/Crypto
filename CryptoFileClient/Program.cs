using System;
using System.Text;
using System.Text.RegularExpressions;

namespace CryptoFileClient
{
    class Program
    {
        private static readonly ApiClient api = new ApiClient();
        private static readonly Regex LoginRegex = new Regex("^[A-Za-z0-9_]{3,32}$");

        static async Task Main()
        {
            Console.WriteLine("=== Клиент защищенного файлового хранилища ===");

            while (true)
            {
                Console.WriteLine();
                Console.WriteLine(api.IsAuthorized ? $"Вы вошли как: {api.CurrentUser}" : "Вы не авторизованы");
                Console.WriteLine("Выберите действие:");
                Console.WriteLine("1. Регистрация");
                Console.WriteLine("2. Авторизация (Вход)");
                Console.WriteLine("3. Загрузить файл на сервер");
                Console.WriteLine("4. Скачать файл с сервера");
                Console.WriteLine("5. Удалить файл с сервера");
                Console.WriteLine("6. Показать список файлов");
                Console.WriteLine("0. Выход");
                Console.Write("> ");

                string? line = Console.ReadLine();
                if (line == null) return;
                string choice = line.Trim();
                if (choice == "0") return;

                try
                {
                    switch (choice)
                    {
                        case "1": await Register(); break;
                        case "2": await Login(); break;
                        case "3": await UploadFile(); break;
                        case "4": await DownloadFile(); break;
                        case "5": await DeleteFile(); break;
                        case "6": await ListFiles(); break;
                        default: Console.WriteLine("Неверный выбор."); break;
                    }
                }
                catch (SessionExpiredException ex)
                {
                    api.Logout();
                    Console.WriteLine($"{ex.Message}");
                }
                catch (HttpRequestException ex)
                {
                    Console.WriteLine($"Ошибка связи с сервером. Проверьте, что он запущен. ({ex.Message})");
                }
                catch (TaskCanceledException)
                {
                    Console.WriteLine("Сервер не ответил вовремя.");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка: {ex.Message}");
                }
            }
        }

        static async Task Register()
        {
            Console.Write("Введите логин (3-32 символа: латиница, цифры, _; регистр не важен): ");
            string login = (Console.ReadLine() ?? "").Trim();
            if (!LoginRegex.IsMatch(login)) { 
                Console.WriteLine("Недопустимый логин."); 
                return; 
            }

            Console.Write("Введите пароль (мин. 6 символов): ");
            string password = Console.ReadLine() ?? "";
            if (password.Length < 6) { 
                Console.WriteLine("Пароль слишком короткий."); 
                return; 
            }

            var result = await api.RegisterAsync(login, password);
            Console.WriteLine(result.Success ? $"{result.Message}" : $"Ошибка регистрации: {result.Message}");
        }

        static async Task Login()
        {
            Console.Write("Введите логин: ");
            string login = (Console.ReadLine() ?? "").Trim();
            Console.Write("Введите пароль: ");
            string password = Console.ReadLine() ?? "";

            if (await api.LoginAsync(login, password))
                Console.WriteLine("Успешный вход!");
            else
                Console.WriteLine("Неверный логин или пароль.");
        }

        static async Task UploadFile()
        {
            if (!RequireAuth()) return;

            Console.Write("Введите путь к файлу: ");
            string filePath = (Console.ReadLine() ?? "").Trim().Trim('"');
            if (!File.Exists(filePath)) { 
                Console.WriteLine("Файл не найден."); 
                return; 
            }

            byte[]? key = ReadKey();
            if (key == null) return;

            Console.WriteLine("Выберите алгоритм шифрования:");
            Console.WriteLine("1. RC5");
            Console.WriteLine("2. MacGuffin");
            Console.Write("> ");
            string algoChoice = (Console.ReadLine() ?? "").Trim();

            byte algorithmId;
            int rounds = -1;
            if (algoChoice == "1")
            {
                Console.WriteLine("Размер слова RC5 (блок = 2 слова):");
                Console.WriteLine("1. 16 бит (блок 32 бита)");
                Console.WriteLine("2. 32 бита (блок 64 бита, стандартный)");
                Console.WriteLine("3. 64 бита (блок 128 бит)");
                Console.Write("> ");
                string wordChoice = (Console.ReadLine() ?? "").Trim();
                if (wordChoice == "1") algorithmId = FileService.ALGO_RC5_16;
                else if (wordChoice == "2") algorithmId = FileService.ALGO_RC5;
                else if (wordChoice == "3") algorithmId = FileService.ALGO_RC5_64;
                else { Console.WriteLine("Неверный выбор размера слова."); return; }

                int? chosenRounds = ReadRounds(algorithmId);
                if (chosenRounds == null) return;
                rounds = chosenRounds.Value;
            }
            else if (algoChoice == "2") algorithmId = FileService.ALGO_MACGuffin;
            else { 
                Console.WriteLine("Неверный выбор алгоритма.");
                return;
            }

            CipherMode? mode = ReadMode();
            if (mode == null) return;

            PaddingMode? padding = ReadPadding();
            if (padding == null) return;

            Console.WriteLine("Шифруем...");
            byte[] encryptedData = await FileService.EncryptFileAsync(filePath, key, algorithmId, rounds, mode.Value, padding.Value);

            Console.WriteLine("Отправляем...");
            string serverFileName = Path.GetFileName(filePath) + ".enc";
            var result = await api.UploadFileAsync(encryptedData, serverFileName);
            Console.WriteLine($"{result.Message}");
        }

        static async Task DownloadFile()
        {
            if (!RequireAuth()) return;

            var file = await PickFileAsync("Выберите номер: ");
            if (file == null) return;

            byte[]? data = await api.DownloadFileAsync(file.FileName);
            if (data == null) { 
                Console.WriteLine("Ошибка скачивания.");
                return;
            }

            byte[]? key = ReadKey();
            if (key == null) return;

            string baseName = file.FileName.EndsWith(".enc", StringComparison.OrdinalIgnoreCase)
                ? file.FileName[..^4]
                : file.FileName;
            string outputPath = Path.Combine(Directory.GetCurrentDirectory(), "downloaded_" + Path.GetFileName(baseName));

            try
            {
                await FileService.DecryptFileAsync(data, key, outputPath);
                Console.WriteLine($"Файл сохранен: {outputPath}");
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or ArgumentException)
            {
                Console.WriteLine("Неверный ключ или файл поврежден.");
            }
        }

        static async Task DeleteFile()
        {
            if (!RequireAuth()) return;

            var file = await PickFileAsync("Выберите номер для удаления: ");
            if (file == null) return;

            if (await api.DeleteFileAsync(file.FileName))
                Console.WriteLine("Файл удален.");
            else
                Console.WriteLine("Ошибка удаления.");
        }

        static async Task ListFiles()
        {
            if (!RequireAuth()) return;
            await ShowFilesAsync();
        }

        static bool RequireAuth()
        {
            if (api.IsAuthorized) return true;
            Console.WriteLine("Сначала авторизуйтесь!");
            return false;
        }

        static int? ReadRounds(byte algorithmId)
        {
            int defaultRounds = FileService.DefaultRoundsFor(algorithmId);
            Console.Write($"Число раундов RC5 (0-255, Enter = {defaultRounds}): ");
            string text = (Console.ReadLine() ?? "").Trim();

            if (text.Length == 0)
            {
                Console.WriteLine($"Число раундов не введено: используется значение по умолчанию для выбранной длины слова, r = {defaultRounds}.");
                return -1;
            }

            if (!int.TryParse(text, out int rounds) || rounds < 0 || rounds > 255)
            {
                Console.WriteLine("Неверное число раундов (допустимо от 0 до 255).");
                return null;
            }

            if (rounds <= 1)
                Console.WriteLine($"Внимание: при r = {rounds} шифрование практически не защищает данные. Продолжаем с выбранным значением.");

            return rounds;
        }

        static CipherMode? ReadMode()
        {
            Console.WriteLine("Режим шифрования:");
            Console.WriteLine("1. ECB");
            Console.WriteLine("2. CBC (по умолчанию)");
            Console.WriteLine("3. PCBC");
            Console.WriteLine("4. CFB");
            Console.WriteLine("5. OFB");
            Console.WriteLine("6. CTR");
            Console.WriteLine("7. RandomDelta");
            Console.Write("> Enter = CBC: ");
            string text = (Console.ReadLine() ?? "").Trim();

            switch (text)
            {
                case "":
                    Console.WriteLine("Режим не выбран: используется CBC.");
                    return CipherMode.CBC;
                case "1":
                    Console.WriteLine("Внимание: в режиме ECB одинаковые блоки открытого текста дают одинаковые блоки шифртекста, структура данных остаётся видимой.");
                    return CipherMode.ECB;
                case "2": return CipherMode.CBC;
                case "3": return CipherMode.PCBC;
                case "4": return CipherMode.CFB;
                case "5": return CipherMode.OFB;
                case "6": return CipherMode.CTR;
                case "7": return CipherMode.RandomDelta;
                default:
                    Console.WriteLine("Неверный выбор режима.");
                    return null;
            }
        }

        static PaddingMode? ReadPadding()
        {
            Console.WriteLine("Дополнение последнего блока:");
            Console.WriteLine("1. Zeros (нулями)");
            Console.WriteLine("2. ANSI_X923");
            Console.WriteLine("3. PKCS7 (по умолчанию)");
            Console.WriteLine("4. ISO_10126");
            Console.Write("> Enter = PKCS7: ");
            string text = (Console.ReadLine() ?? "").Trim();

            switch (text)
            {
                case "":
                    Console.WriteLine("Дополнение не выбрано: используется PKCS7.");
                    return PaddingMode.PKCS7;
                case "1":
                    Console.WriteLine("Внимание: при дополнении нулями нулевые байты в конце файла будут потеряны при дешифровании, а неверный ключ не будет обнаружен.");
                    return PaddingMode.Zeros;
                case "2": return PaddingMode.ANSI_X923;
                case "3": return PaddingMode.PKCS7;
                case "4": return PaddingMode.ISO_10126;
                default:
                    Console.WriteLine("Неверный выбор дополнения.");
                    return null;
            }
        }

        static byte[]? ReadKey()
        {
            Console.Write("Введите ключ шифрования (1-255 байт): ");
            string text = Console.ReadLine() ?? "";
            if (text.Length == 0) { Console.WriteLine("Ключ не может быть пустым."); return null; }
            return Encoding.UTF8.GetBytes(text);
        }

        static async Task<List<RemoteFile>?> ShowFilesAsync()
        {
            List<RemoteFile> files = await api.GetFilesAsync();
            if (files.Count == 0) {
                Console.WriteLine("На сервере нет файлов.");
                return null;
            }

            Console.WriteLine("\nФайлы на сервере:");
            for (int i = 0; i < files.Count; i++)
                Console.WriteLine($"{i + 1}. {files[i].FileName}  |  {files[i].Size} байт  |  {files[i].FilePath}");
            return files;
        }

        static async Task<RemoteFile?> PickFileAsync(string prompt)
        {
            var files = await ShowFilesAsync();
            if (files == null) return null;

            Console.Write(prompt);
            if (!int.TryParse(Console.ReadLine(), out int number) || number < 1 || number > files.Count)
            {
                Console.WriteLine("Неверный номер.");
                return null;
            }
            return files[number - 1];
        }
    }
}