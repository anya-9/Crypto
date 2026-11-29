namespace CryptoFileClient
{
    public enum CipherMode
    {
        ECB,
        CBC,
        PCBC,
        CFB,
        OFB,
        CTR,
        RandomDelta
    }

    public enum PaddingMode
    {
        Zeros,
        ANSI_X923,
        PKCS7,
        ISO_10126
    }
}