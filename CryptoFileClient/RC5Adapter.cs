using System;

namespace CryptoFileClient
{
    public class RC5Adapter : ISymmetricCipher
    {
        private RC5? _rc5;
        private readonly int _wordBits;
        private readonly int _rounds;

        public int BlockSize => _wordBits / 4;
        
        public int Rounds => _rounds;

        public RC5Adapter(int wordBits = 32, int rounds = -1)
        {
            if (wordBits != 16 && wordBits != 32 && wordBits != 64)
                throw new ArgumentException("Размер слова RC5: 16, 32 или 64 бита");
            _wordBits = wordBits;
            _rounds = rounds >= 0 ? rounds : (wordBits == 64 ? 16 : 12);
        }

        public void SetKey(byte[] key)
        {
            if (key == null || key.Length == 0)
                throw new ArgumentException("Ключ не может быть пустым");

            _rc5 = new RC5(key, _rounds, _wordBits);
        }

        public byte[] EncryptBlock(byte[] block) => _rc5!.EncryptBlock(block);

        public byte[] DecryptBlock(byte[] block) => _rc5!.DecryptBlock(block);
    }
}