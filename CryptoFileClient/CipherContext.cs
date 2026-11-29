using System;
using System.Numerics;

namespace CryptoFileClient
{
    public class CipherContext
    {
        private readonly ISymmetricCipher cipher;
        private readonly CipherMode mode;
        private readonly PaddingMode paddingMode;
        private readonly byte[]? iv;

        public int BlockSize => cipher.BlockSize;
        public CipherMode Mode => mode;

        public CipherContext(ISymmetricCipher cipher,
                     byte[] key,
                     CipherMode mode,
                     PaddingMode padding,
                     byte[]? iv = null)
        {
            if (cipher == null)
                throw new ArgumentNullException(nameof(cipher));
            if (key == null)
                throw new ArgumentNullException(nameof(key));

            this.cipher = cipher;
            this.mode = mode;
            this.paddingMode = padding;
        
            if (iv == null && mode == CipherMode.RandomDelta)
            {
                byte[] generatedIv = new byte[cipher.BlockSize];
                System.Security.Cryptography.RandomNumberGenerator.Fill(generatedIv);
                this.iv = generatedIv;
            }
            else
            {
                this.iv = iv == null ? null : (byte[])iv.Clone();
            }

            cipher.SetKey(key);

            ValidateParams();
        }

        private void ValidateParams()
        {
            if (cipher.BlockSize <= 0)
                throw new ArgumentException("BlockSize must be > 0");

            if (mode == CipherMode.ECB)
                return;

            if (iv == null)
                throw new ArgumentException("IV required for this mode");

            if (iv.Length != cipher.BlockSize)
                throw new ArgumentException($"IV must be {cipher.BlockSize} bytes");
        }

        public byte[] Encrypt(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));

            byte[] padded = Padding.Pad(data, cipher.BlockSize, paddingMode);
            var state = new OperationState(iv, cipher.BlockSize);
            return TransformBlocks(padded, decrypt: false, state);
        }

        public byte[] Decrypt(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            var state = new OperationState(iv, cipher.BlockSize);
            byte[] raw = TransformBlocks(data, decrypt: true, state);
            return Padding.Unpad(raw, cipher.BlockSize, paddingMode);
        }

        public Task<byte[]> EncryptAsync(byte[] data)
        {
            return Task.Run(() => Encrypt(data));
        }

        public Task<byte[]> DecryptAsync(byte[] data)
        {
            return Task.Run(() => Decrypt(data));
        }

        private const int FileBufferSize = 64 * 1024;

        private static FileStream OpenInputFile(string path) => new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read, FileBufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        private static FileStream OpenOutputFile(string path) => new FileStream(
            path, FileMode.Create, FileAccess.Write, FileShare.None, FileBufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        public async Task EncryptAsync(string inputPath, string outputPath)
        {
            await using FileStream input = OpenInputFile(inputPath);
            await using FileStream output = OpenOutputFile(outputPath);

            byte[] buffer = new byte[FileBufferSize];
            var state = new OperationState(iv, cipher.BlockSize);

            while (true)
            {
                int bytesRead = await input.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false);
                bool isFinal = bytesRead < buffer.Length;
                byte[] data = isFinal ? Padding.Pad(buffer[..bytesRead], cipher.BlockSize, paddingMode) : buffer;

                byte[] encrypted = await Task.Run(() => TransformBlocks(data, decrypt: false, state));
                await output.WriteAsync(encrypted);

                if (isFinal)
                    break;
            }
        }

        public async Task DecryptAsync(string inputPath, string outputPath)
        {
            await using FileStream input = OpenInputFile(inputPath);

            if (input.Length % cipher.BlockSize != 0)
                throw new ArgumentException("Размер зашифрованных данных должен быть кратен размеру блока");

            await using FileStream output = OpenOutputFile(outputPath);
            byte[] buffer = new byte[FileBufferSize];
            var state = new OperationState(iv, cipher.BlockSize);

            while (true)
            {
                int bytesRead = await input.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false);
                if (bytesRead == 0)
                    break;

                byte[] data = bytesRead == buffer.Length ? buffer : buffer[..bytesRead];
                byte[] decrypted = await Task.Run(() => TransformBlocks(data, decrypt: true, state));

                if (input.Position == input.Length)
                {
                    decrypted = Padding.Unpad(decrypted, cipher.BlockSize, paddingMode);
                }

                await output.WriteAsync(decrypted);
            }
        }

        private sealed class OperationState
        {
            public byte[] Previous;
            public byte[] PreviousPlain;
            public long BlockIndex;

            public OperationState(byte[]? iv, int blockSize)
            {
                Previous = iv == null ? new byte[blockSize] : (byte[])iv.Clone();
                PreviousPlain = new byte[blockSize];
                BlockIndex = 0;
            }
        }

        private byte[] TransformBlocks(byte[] data, bool decrypt, OperationState state)
        {
            if (data.Length % cipher.BlockSize != 0)
                throw new InvalidOperationException("Data size must be multiple of block size");

            return mode switch
            {
                CipherMode.ECB => decrypt ? DecryptECB(data) : EncryptECB(data),
                CipherMode.CBC => decrypt ? DecryptCBC(data, state) : EncryptCBC(data, state),
                CipherMode.PCBC => decrypt ? DecryptPCBC(data, state) : EncryptPCBC(data, state),
                CipherMode.CFB => decrypt ? DecryptCFB(data, state) : EncryptCFB(data, state),
                CipherMode.OFB => CryptOFB(data, state),
                CipherMode.CTR => CryptCTR(data, state),
                CipherMode.RandomDelta => CryptRandomDelta(data, state),
                _ => throw new ArgumentOutOfRangeException(nameof(mode))
            };
        }


        private byte[] EncryptECB(byte[] data)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                byte[] block = GetBlock(data, offset);
                byte[] encrypted = cipher.EncryptBlock(block);
                WriteBlock(result, encrypted, offset);
            });

            return result;
        }

        private byte[] DecryptECB(byte[] data)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                byte[] block = GetBlock(data, offset);
                byte[] decrypted = cipher.DecryptBlock(block);
                WriteBlock(result, decrypted, offset);
            });

            return result;
        }


        private byte[] EncryptCBC(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            byte[] result = new byte[data.Length];
            byte[] previous = state.Previous;

            for (int offset = 0; offset < data.Length; offset += bs)
            {
                byte[] block = GetBlock(data, offset);
                byte[] xored = BitOps.XorBlocks(block, previous);
                byte[] encrypted = cipher.EncryptBlock(xored);
                WriteBlock(result, encrypted, offset);
                previous = encrypted;
            }

            state.Previous = previous;
            return result;
        }

        private byte[] DecryptCBC(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];
            byte[] prevState = state.Previous;

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                byte[] encrypted = GetBlock(data, offset);
                byte[] decrypted = cipher.DecryptBlock(encrypted);
                byte[] prev = (i == 0) ? prevState : GetBlock(data, offset - bs);
                byte[] plain = BitOps.XorBlocks(decrypted, prev);
                WriteBlock(result, plain, offset);
            });

            if (blockCount > 0)
                state.Previous = GetBlock(data, (blockCount - 1) * bs);

            return result;
        }

        private byte[] EncryptPCBC(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            byte[] result = new byte[data.Length];
            byte[] prevPlain = state.PreviousPlain;
            byte[] prevEncrypted = state.Previous;

            for (int offset = 0; offset < data.Length; offset += bs)
            {
                byte[] plain = GetBlock(data, offset);
                byte[] xored = BitOps.XorBlocks(BitOps.XorBlocks(plain, prevPlain), prevEncrypted);
                byte[] encrypted = cipher.EncryptBlock(xored);
                WriteBlock(result, encrypted, offset);
                prevPlain = plain;
                prevEncrypted = encrypted;
            }

            state.PreviousPlain = prevPlain;
            state.Previous = prevEncrypted;
            return result;
        }

        private byte[] DecryptPCBC(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            byte[] result = new byte[data.Length];
            byte[] prevPlain = state.PreviousPlain;
            byte[] prevEncrypted = state.Previous;

            for (int offset = 0; offset < data.Length; offset += bs)
            {
                byte[] encrypted = GetBlock(data, offset);
                byte[] decrypted = cipher.DecryptBlock(encrypted);
                byte[] plain = BitOps.XorBlocks(prevEncrypted, BitOps.XorBlocks(decrypted, prevPlain));
                WriteBlock(result, plain, offset);
                prevPlain = plain;
                prevEncrypted = encrypted;
            }

            state.PreviousPlain = prevPlain;
            state.Previous = prevEncrypted;
            return result;
        }


        private byte[] EncryptCFB(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            byte[] result = new byte[data.Length];
            byte[] prev = state.Previous;

            for (int offset = 0; offset < data.Length; offset += bs)
            {
                byte[] gamma = cipher.EncryptBlock(prev);
                byte[] plain = GetBlock(data, offset);
                byte[] encrypted = BitOps.XorBlocks(plain, gamma);
                WriteBlock(result, encrypted, offset);
                prev = encrypted;
            }

            state.Previous = prev;
            return result;
        }

        private byte[] DecryptCFB(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];
            byte[] prevState = state.Previous;

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                byte[] encrypted = GetBlock(data, offset);
                byte[] prev = (i == 0) ? prevState : GetBlock(data, offset - bs);
                byte[] gamma = cipher.EncryptBlock(prev);
                byte[] plain = BitOps.XorBlocks(gamma, encrypted);
                WriteBlock(result, plain, offset);
            });

            if (blockCount > 0)
                state.Previous = GetBlock(data, (blockCount - 1) * bs);

            return result;
        }

        private byte[] CryptOFB(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            byte[] result = new byte[data.Length];
            byte[] gamma = state.Previous;

            for (int offset = 0; offset < data.Length; offset += bs)
            {
                gamma = cipher.EncryptBlock(gamma);
                byte[] block = GetBlock(data, offset);
                byte[] output = BitOps.XorBlocks(block, gamma);
                WriteBlock(result, output, offset);
            }

            state.Previous = gamma;
            return result;
        }

        private byte[] CryptCTR(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];

            long baseIndex = state.BlockIndex;

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                byte[] counter = CreateCounter(baseIndex + i);
                byte[] gamma = cipher.EncryptBlock(counter);
                byte[] block = GetBlock(data, offset);
                byte[] output = BitOps.XorBlocks(block, gamma);
                WriteBlock(result, output, offset);
            });

            state.BlockIndex += blockCount;
            return result;
        }

        private byte[] CreateCounter(long blockIndex)
        {
            byte[] counter = (byte[])iv!.Clone();
            int start = counter.Length / 2;

            long carry = blockIndex;
            for (int i = counter.Length - 1; i >= start && carry > 0; i--)
            {
                long sum = counter[i] + (carry & 0xFF);
                counter[i] = (byte)sum;
                carry = (carry >> 8) + (sum >> 8);
            }

            return counter;
        }


        private byte[] CryptRandomDelta(byte[] data, OperationState state)
        {
            int bs = cipher.BlockSize;
            int blockCount = data.Length / bs;
            byte[] result = new byte[data.Length];

            int half = bs / 2;

            BigInteger initial = new BigInteger(new ReadOnlySpan<byte>(iv!, 0, half),
                                                isUnsigned: true);

            BigInteger delta = new BigInteger(new ReadOnlySpan<byte>(iv!, half, half),
                                              isUnsigned: true);

            long baseIndex = state.BlockIndex;

            Parallel.For(0, blockCount, i =>
            {
                int offset = i * bs;
                BigInteger counter = initial + new BigInteger(baseIndex + i) * delta;
                byte[] counterBytes = counter.ToByteArray(isUnsigned: true);
                byte[] padded = new byte[bs];
                Array.Copy(counterBytes, padded, Math.Min(counterBytes.Length, bs));

                byte[] gamma = cipher.EncryptBlock(padded);
                byte[] block = GetBlock(data, offset);
                for (int j = 0; j < bs; j++)
                    result[offset + j] = (byte)(block[j] ^ gamma[j]);
            });

            state.BlockIndex += blockCount;
            return result;
        }


        private byte[] GetBlock(byte[] data, int offset)
        {
            byte[] block = new byte[cipher.BlockSize];
            Array.Copy(data, offset, block, 0, cipher.BlockSize);
            return block;
        }

        private void WriteBlock(byte[] dest, byte[] block, int offset)
        {
            Array.Copy(block, 0, dest, offset, block.Length);
        }
    }
}