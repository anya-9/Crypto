using System;

namespace CryptoFileClient
{
    public static class Padding
    {
        public static byte[] Pad(byte[] data, int blockSize, PaddingMode mode)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (blockSize <= 0)
                throw new ArgumentException("blockSize must be > 0", nameof(blockSize));

            int remainder = data.Length % blockSize;
            int padLen;

            if (mode == PaddingMode.Zeros)
            {
                padLen = remainder == 0 ? 0 : blockSize - remainder;
            }
            else
            {
                padLen = remainder == 0 ? blockSize : blockSize - remainder;
            }

            if (padLen == 0)
                return (byte[])data.Clone();

            byte[] result = new byte[data.Length + padLen];
            Array.Copy(data, 0, result, 0, data.Length);

            switch (mode)
            {
                case PaddingMode.Zeros:
                    break;

                case PaddingMode.ANSI_X923:
                    result[result.Length - 1] = (byte)padLen;
                    break;

                case PaddingMode.PKCS7:
                    for (int i = data.Length; i < result.Length; i++)
                        result[i] = (byte)padLen;
                    break;

                case PaddingMode.ISO_10126:
                    if (padLen > 1)
                    {
                        var rng = new Random();
                        for (int i = data.Length; i < result.Length - 1; i++)
                            result[i] = (byte)rng.Next(256);
                    }
                    result[result.Length - 1] = (byte)padLen;
                    break;

                default:
                    throw new ArgumentOutOfRangeException(nameof(mode));
            }

            return result;
        }

        public static byte[] Unpad(byte[] data, int blockSize, PaddingMode mode)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (blockSize <= 0)
                throw new ArgumentException("blockSize must be > 0", nameof(blockSize));
            if (data.Length % blockSize != 0)
                throw new InvalidOperationException("data size not multiple of blockSize");

            switch (mode)
            {
                case PaddingMode.Zeros:
                    return RemoveZerosPadding(data, blockSize);

                case PaddingMode.ANSI_X923:
                    if (data.Length == 0)
                        throw new InvalidOperationException("data is empty");
                    return RemoveAnsiX923Padding(data, blockSize);

                case PaddingMode.PKCS7:
                    if (data.Length == 0)
                        throw new InvalidOperationException("data is empty");
                    return RemovePkcs7Padding(data, blockSize);

                case PaddingMode.ISO_10126:
                    if (data.Length == 0)
                        throw new InvalidOperationException("data is empty");
                    return RemoveIso10126Padding(data, blockSize);

                default:
                    throw new ArgumentOutOfRangeException(nameof(mode));
            }
        }

        private static byte[] RemoveZerosPadding(byte[] data, int blockSize)
        {
            int end = data.Length;
            int maxStrip = blockSize - 1;
            int stripped = 0;
            while (end > 0 && data[end - 1] == 0 && stripped < maxStrip)
            {
                end--;
                stripped++;
            }

            if (end == 0 && data.Length > 0)
            {
                end = 1;
            }

            byte[] result = new byte[end];
            Array.Copy(data, result, end);
            return result;
        }

        private static byte[] RemoveAnsiX923Padding(byte[] data, int blockSize)
        {
            int padLen = data[data.Length - 1];
            ValidatePadLen(padLen, data.Length, blockSize);

            for (int i = data.Length - padLen; i < data.Length - 1; i++)
            {
                if (data[i] != 0)
                    throw new InvalidOperationException("Invalid ANSI X.923 padding");
            }

            return TakeFirst(data, data.Length - padLen);
        }

        private static byte[] RemovePkcs7Padding(byte[] data, int blockSize)
        {
            int padLen = data[data.Length - 1];
            ValidatePadLen(padLen, data.Length, blockSize);

            for (int i = data.Length - padLen; i < data.Length; i++)
            {
                if (data[i] != padLen)
                    throw new InvalidOperationException("Invalid PKCS7 padding");
            }

            return TakeFirst(data, data.Length - padLen);
        }

        private static byte[] RemoveIso10126Padding(byte[] data, int blockSize)
        {
            int padLen = data[data.Length - 1];
            ValidatePadLen(padLen, data.Length, blockSize);

            return TakeFirst(data, data.Length - padLen);
        }

        private static void ValidatePadLen(int padLen, int dataLen, int blockSize)
        {
            if (padLen == 0 || padLen > blockSize || padLen > dataLen)
                throw new InvalidOperationException("Invalid padding length");
        }

        private static byte[] TakeFirst(byte[] data, int count)
        {
            byte[] result = new byte[count];
            Array.Copy(data, result, count);
            return result;
        }
    }
}