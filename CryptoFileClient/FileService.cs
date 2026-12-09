using System;

namespace CryptoFileClient
{
    public class FileService
    {
        public const byte ALGO_RC5 = 1;        // RC5-32
        public const byte ALGO_MACGuffin = 2;
        public const byte ALGO_RC5_16 = 3;     // RC5-16
        public const byte ALGO_RC5_64 = 4;     // RC5-64

        public const int MacGuffinRounds = 32;

        private const int MaxKeyBytes = 255;

        // Служебный заголовок без IV: [ID алгоритма][число раундов][режим][дополнение]
        private const int HeaderSize = 4;

        private static ISymmetricCipher CreateCipher(byte algorithmId, int rounds) => algorithmId switch
        {
            ALGO_RC5 => new RC5Adapter(32, rounds),
            ALGO_RC5_16 => new RC5Adapter(16, rounds),
            ALGO_RC5_64 => new RC5Adapter(64, rounds),
            ALGO_MACGuffin => new MacGuffinAdapter(),
            _ => throw new InvalidDataException("Неизвестный алгоритм шифрования")
        };

        public static int DefaultRoundsFor(byte algorithmId) =>
            CreateCipher(algorithmId, -1) is RC5Adapter rc5 ? rc5.Rounds : MacGuffinRounds;


        private static byte[] PrepareKey(byte[] key, byte algorithmId)
        {
            if (key == null || key.Length == 0)
                throw new ArgumentException("Ключ не может быть пустым");
            if (key.Length > MaxKeyBytes)
                throw new ArgumentException($"Ключ слишком длинный (максимум {MaxKeyBytes} байт)");

            if (algorithmId == ALGO_MACGuffin)
                return System.Security.Cryptography.SHA256.HashData(key)[..16];

            return key;
        }


        public static async Task<byte[]> EncryptFileAsync(string filePath, byte[] key,
            byte algorithmId = ALGO_RC5, int rounds = -1,
            CipherMode mode = CipherMode.CBC, PaddingMode padding = PaddingMode.PKCS7)
        {
            if (rounds < -1 || rounds > 255)
                throw new ArgumentException("Число раундов должно быть от 0 до 255");
            if (!Enum.IsDefined(typeof(CipherMode), mode))
                throw new ArgumentException("Неизвестный режим шифрования");
            if (!Enum.IsDefined(typeof(PaddingMode), padding))
                throw new ArgumentException("Неизвестный вид дополнения");

            ISymmetricCipher cipher = CreateCipher(algorithmId, rounds); // для MacGuffin переданное число раундов будет проигнорировано
            int usedRounds = cipher is RC5Adapter rc5 ? rc5.Rounds : MacGuffinRounds;
            byte[] preparedKey = PrepareKey(key, algorithmId);

            int ivSize = cipher.BlockSize;
            byte[] iv = new byte[ivSize];
            System.Security.Cryptography.RandomNumberGenerator.Fill(iv);

            var context = new CipherContext(cipher, preparedKey, mode, padding, iv);

            byte[] plain = await File.ReadAllBytesAsync(filePath);

            if (padding == PaddingMode.Zeros && plain.Length == 0)
                throw new ArgumentException("Пустой файл нельзя зашифровать с дополнением Zeros");

            if (mode == CipherMode.CTR && ivSize == 4 && plain.Length / ivSize + 1 > 65536)
                throw new ArgumentException("Режим CTR с блоком 32 бита (RC5-16) допускает файлы не более 256 КБ");

            byte[] encrypted = await context.EncryptAsync(plain);

            // Формат файла: [ID алгоритма][число раундов][режим][дополнение][IV (размер блока)][Данные]
            byte[] result = new byte[HeaderSize + ivSize + encrypted.Length];
            result[0] = algorithmId;
            result[1] = (byte)usedRounds;
            result[2] = (byte)mode;
            result[3] = (byte)padding;
            Array.Copy(iv, 0, result, HeaderSize, ivSize);
            Array.Copy(encrypted, 0, result, HeaderSize + ivSize, encrypted.Length);
            return result;
        }

        public static async Task DecryptFileAsync(byte[] encryptedData, byte[] key, string outputPath)
        {
            if (encryptedData == null || encryptedData.Length <= HeaderSize)
                throw new InvalidDataException("Файл слишком мал или поврежден");

            byte algorithmId = encryptedData[0];
            int rounds = encryptedData[1];

            if (!Enum.IsDefined(typeof(CipherMode), (int)encryptedData[2]))
                throw new InvalidDataException("Неизвестный режим шифрования в заголовке файла");
            if (!Enum.IsDefined(typeof(PaddingMode), (int)encryptedData[3]))
                throw new InvalidDataException("Неизвестный вид дополнения в заголовке файла");
            CipherMode mode = (CipherMode)encryptedData[2];
            PaddingMode padding = (PaddingMode)encryptedData[3];

            ISymmetricCipher cipher = CreateCipher(algorithmId, rounds);

            int ivSize = cipher.BlockSize;
            if (encryptedData.Length <= HeaderSize + ivSize)
                throw new InvalidDataException("Файл слишком мал или поврежден");

            byte[] iv = encryptedData[HeaderSize..(HeaderSize + ivSize)];
            byte[] cipherText = encryptedData[(HeaderSize + ivSize)..];
            if (cipherText.Length % ivSize != 0)
                throw new InvalidDataException("Размер шифртекста не кратен размеру блока: файл поврежден");

            var context = new CipherContext(cipher, PrepareKey(key, algorithmId), mode, padding, iv);

            byte[] plain = await context.DecryptAsync(cipherText);
            await File.WriteAllBytesAsync(outputPath, plain);
        }
    }
}