using System;

namespace CryptoFileClient
{
    public class RC5
    {
        private readonly ulong[] _S; // таблица ключей
        private readonly int _rounds;
        private readonly int _w; // размер слова ( в бит)
        private readonly int _u; // размер слова (в байт   w/8)
        private readonly ulong _mask;  // 2^w - 1    (mod 2^w)
        private readonly ulong _rotMask; // маска для сдвигов

        public int WordBits => _w;
        public int BlockSize => 2 * _u;   // 4/8/16 байт (блок = 2слова)

        public RC5(byte[] key, int rounds = 12, int wordBits = 32)
        {
            if (wordBits != 16 && wordBits != 32 && wordBits != 64)
                throw new ArgumentException("Размер слова RC5: 16, 32 или 64 бита");
            if (rounds < 0 || rounds > 255)
                throw new ArgumentException("Число раундов RC5: 0..255");
            if (key == null || key.Length == 0)
                throw new ArgumentException("Ключ не может быть пустым");
            if (key.Length > 255)
                throw new ArgumentException("Длина ключа RC5: не более 255 байт");

            _w = wordBits;
            _u = wordBits / 8;
            _mask = wordBits == 64 ? ulong.MaxValue : (1UL << wordBits) - 1;
            _rotMask = (ulong)(wordBits - 1);
            _rounds = rounds;
            _S = new ulong[2 * (rounds + 1)];
            KeyExpansion(key);
        }

        private static void GetConstants(int w, out ulong p, out ulong q)
        {
            switch (w)
            {
                case 16: 
                    p = 0xB7E1;
                    q = 0x9E37;
                    break;
                case 32: 
                    p = 0xB7E15163;
                    q = 0x9E3779B9;
                    break;
                default: 
                    p = 0xB7E151628AED2A6B; 
                    q = 0x9E3779B97F4A7C15; 
                    break;
            }
        }

        private void KeyExpansion(byte[] key)
        {
            unchecked
            {
                GetConstants(_w, out ulong P, out ulong Q);

                _S[0] = P;
                for (int i = 1; i < _S.Length; i++)
                    _S[i] = (_S[i - 1] + Q) & _mask;

                int c = Math.Max(1, (key.Length + _u - 1) / _u);
                ulong[] L = new ulong[c];
                for (int i = key.Length - 1; i >= 0; i--)
                    L[i / _u] = ((L[i / _u] << 8) + key[i]) & _mask;

                ulong A = 0, B = 0;
                int iS = 0, iL = 0;
                int steps = 3 * Math.Max(_S.Length, c);
                for (int k = 0; k < steps; k++)
                {
                    A = _S[iS] = RotateLeft((_S[iS] + A + B) & _mask, 3);
                    B = L[iL] = RotateLeft((L[iL] + A + B) & _mask, (A + B) & _mask);
                    iS = (iS + 1) % _S.Length;
                    iL = (iL + 1) % c;
                }
            }
        }

        public byte[] EncryptBlock(byte[] block)
        {
            if (block == null || block.Length != BlockSize)
                throw new ArgumentException($"Размер блока должен быть {BlockSize} байт");

            ulong A = LoadLE(block, 0);
            ulong B = LoadLE(block, _u);

            unchecked
            {
                A = (A + _S[0]) & _mask;
                B = (B + _S[1]) & _mask;

                for (int r = 1; r <= _rounds; r++)
                {
                    A = (RotateLeft(A ^ B, B) + _S[2 * r]) & _mask;
                    B = (RotateLeft(B ^ A, A) + _S[2 * r + 1]) & _mask;
                }
            }

            byte[] result = new byte[BlockSize];
            StoreLE(A, result, 0);
            StoreLE(B, result, _u);
            return result;
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block == null || block.Length != BlockSize)
                throw new ArgumentException($"Block must be {BlockSize} bytes");

            ulong A = LoadLE(block, 0);
            ulong B = LoadLE(block, _u);

            unchecked
            {
                for (int r = _rounds; r >= 1; r--)
                {
                    B = RotateRight((B - _S[2 * r + 1]) & _mask, A) ^ A;
                    A = RotateRight((A - _S[2 * r]) & _mask, B) ^ B;
                }
                B = (B - _S[1]) & _mask;
                A = (A - _S[0]) & _mask;
            }

            byte[] result = new byte[BlockSize];
            StoreLE(A, result, 0);
            StoreLE(B, result, _u);
            return result;
        }

        private ulong RotateLeft(ulong x, ulong y)
        {
            int s = (int)(y & _rotMask);
            if (s == 0) return x;
            return ((x << s) | (x >> (_w - s))) & _mask;
        }

        private ulong RotateRight(ulong x, ulong y)
        {
            int s = (int)(y & _rotMask);
            if (s == 0) return x;
            return ((x >> s) | (x << (_w - s))) & _mask;
        }

        private ulong LoadLE(byte[] b, int offset)
        {
            ulong v = 0;
            for (int k = _u - 1; k >= 0; k--)
                v = (v << 8) | b[offset + k];
            return v;
        }

        private void StoreLE(ulong v, byte[] b, int offset)
        {
            for (int k = 0; k < _u; k++)
            {
                b[offset + k] = (byte)(v & 0xFF);
                v >>= 8;
            }
        }
    }
}