using System;

namespace CryptoFileClient
{
    public class MacGuffinAdapter : ISymmetricCipher
    {
        private MacGuffin? _cipher;
        public int BlockSize => 8;

        public void SetKey(byte[] key)
        {
            byte[] fixedKey = new byte[16];
            Array.Copy(key, fixedKey, Math.Min(key.Length, 16));
            _cipher = new MacGuffin(fixedKey);
        }

        public byte[] EncryptBlock(byte[] block) => _cipher!.EncryptBlock(block);
        public byte[] DecryptBlock(byte[] block) => _cipher!.DecryptBlock(block);
    }
}