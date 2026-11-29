using System;
using System.Collections.Generic;

namespace CryptoFileClient
{
    public static class BitOps
    {
        public static byte[] XorBlocks(byte[] a, byte[] b)
        {
            if (a.Length != b.Length)
                throw new ArgumentException("XorBlocks: size mismatch");
            byte[] result = new byte[a.Length];
            for (int i = 0; i < a.Length; i++)
                result[i] = (byte)(a[i] ^ b[i]);
            return result;
        }

        public static byte[] XorBlocks(byte[] a, byte[] b, int size)
        {
            if (a.Length < size || b.Length < size)
                throw new ArgumentException("XorBlocks: input too small");
            byte[] result = new byte[size];
            for (int i = 0; i < size; i++)
                result[i] = (byte)(a[i] ^ b[i]);
            return result;
        }
    }
}