using System;

namespace CryptoFileClient
{
    public class MacGuffin
    {
        private const int Rounds = 32;
        private ushort[][]? _roundKeys;
        public int BlockSize => 8;

        private static readonly int[][] STables = new int[][]
        {
            new int[] { 2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1, 1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2, 0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1, 3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3 },
            new int[] { 3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2, 3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1, 0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0, 1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3 },
            new int[] { 2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2, 1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1, 3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1, 3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2 },
            new int[] { 1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1, 1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3, 2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2, 3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2 },
            new int[] { 0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1, 2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0, 0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3, 3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1 },
            new int[] { 2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1, 0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2, 3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2, 1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3 },
            new int[] { 0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2, 1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0, 1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1, 2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2 },
            new int[] { 3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0, 2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0, 1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3, 0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3 }
        };

        private static readonly int[][] SInputs = new int[][]
        {
            new[] { 2,  5,  6,  9, 11, 13 },   // S1: a2 a5 b6 b9 c11 c13
            new[] { 1,  4,  7, 10,  8, 14 },   // S2: a1 a4 b7 b10 c8 c14
            new[] { 3,  6,  8, 13,  0, 15 },   // S3: a3 a6 b8 b13 c0 c15
            new[] { 12, 14, 1,  2,  4, 10 },   // S4: a12 a14 b1 b2 c4 c10
            new[] { 0, 10,  3, 14,  6, 12 },   // S5: a0 a10 b3 b14 c6 c12
            new[] { 7,  8, 12, 15,  1,  5 },   // S6: a7 a8 b12 b15 c1 c5
            new[] { 9, 15,  5, 11,  2,  7 },   // S7: a9 a15 b5 b11 c2 c7
            new[] { 11, 13, 0,  4,  3,  9 }    // S8: a11 a13 b0 b4 c3 c9
        };

        public MacGuffin(byte[] key)
        {
            if (key == null || key.Length != 16)
                throw new ArgumentException("MacGuffin требует 128-битный ключ (16 байт)");
            KeySchedule(key);
        }

        private void KeySchedule(byte[] key)
        {
            _roundKeys = new ushort[Rounds][];
            for (int i = 0; i < Rounds; i++) _roundKeys[i] = new ushort[3];

            var w = new ushort[4];

            BytesToWords(key, 0, w);
            for (int h = 0; h < Rounds; h++)
            {
                EncryptWords(w, _roundKeys);
                _roundKeys[h][0] = w[0];
                _roundKeys[h][1] = w[1];
                _roundKeys[h][2] = w[2];
            }

            BytesToWords(key, 8, w);
            
            for (int h = 0; h < Rounds; h++)
            {
                EncryptWords(w, _roundKeys);
                _roundKeys[h][0] ^= w[0];
                _roundKeys[h][1] ^= w[1];
                _roundKeys[h][2] ^= w[2];
            }
        }
        private static void EncryptWords(ushort[] w, ushort[][] keys)
        {
            ushort left = w[0], a = w[1], b = w[2], c = w[3];
            for (int i = 0; i < Rounds; i++)
            {
                ushort t = F((ushort)(a ^ keys[i][0]),
                             (ushort)(b ^ keys[i][1]),
                             (ushort)(c ^ keys[i][2]));
                ushort newC = (ushort)(left ^ t);
                left = a; a = b; b = c; c = newC;
            }
            w[0] = left; w[1] = a; w[2] = b; w[3] = c;
        }

        private static void DecryptWords(ushort[] w, ushort[][] keys)
        {
            ushort r0 = w[0], r1 = w[1], r2 = w[2], r3 = w[3];
            for (int i = Rounds - 1; i >= 0; i--)
            {
                ushort t = F((ushort)(r0 ^ keys[i][0]),
                             (ushort)(r1 ^ keys[i][1]),
                             (ushort)(r2 ^ keys[i][2]));
                ushort oldLeft = (ushort)(r3 ^ t);
                r3 = r2; r2 = r1; r1 = r0; r0 = oldLeft;
            }
            w[0] = r0; w[1] = r1; w[2] = r2; w[3] = r3;
        }
        private static ushort F(ushort a, ushort b, ushort c)
        {
            int t = 0;
            for (int j = 0; j < 8; j++)
            {
                int[] p = SInputs[j];
                int idx = ((a >> p[0]) & 1)
                        | (((a >> p[1]) & 1) << 1)
                        | (((b >> p[2]) & 1) << 2)
                        | (((b >> p[3]) & 1) << 3)
                        | (((c >> p[4]) & 1) << 4)
                        | (((c >> p[5]) & 1) << 5);
                t |= STables[j][idx] << (2 * j);
            }
            return (ushort)t;
        }

        private static void BytesToWords(byte[] src, int offset, ushort[] w)
        {
            for (int i = 0; i < 4; i++)
                w[i] = (ushort)(src[offset + 2 * i] | (src[offset + 2 * i + 1] << 8));
        }

        private static byte[] WordsToBytes(ushort[] w)
        {
            byte[] o = new byte[8];
            for (int i = 0; i < 4; i++)
            {
                o[2 * i] = (byte)(w[i] & 0xFF);
                o[2 * i + 1] = (byte)(w[i] >> 8);
            }
            return o;
        }

        public byte[] EncryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8) throw new ArgumentException("Блок должен быть 8 байт");
            var w = new ushort[4];
            BytesToWords(block, 0, w);
            EncryptWords(w, _roundKeys!);
            return WordsToBytes(w);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8) throw new ArgumentException("Блок должен быть 8 байт");
            var w = new ushort[4];
            BytesToWords(block, 0, w);
            DecryptWords(w, _roundKeys!);
            return WordsToBytes(w);
        }
    }
}