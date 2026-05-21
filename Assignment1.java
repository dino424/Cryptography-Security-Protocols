import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

public class Assignment1 {

    private static final int SIZE = 16;
    private static final int HASH_ITERATIONS = 200;
    private static final int RSA_EXPONENT = 65537;
    private static String password = "S4g3@gR33n!437";

    private static final String RSA_MODULUS_HEX =
            "c406136c12640a665900a9df4df63a84fc855927b729a3a106fb3f379e8e4190" +
            "ebba442f67b93402e535b18a5777e6490e67dbee954bb02175e43b6481e7563d" +
            "3f9ff338f07950d1553ee6c343d3f8148f71b4d2df8da7efb39f846ac07c8652" +
            "01fbb35ea4d71dc5f858d9d41aaa856d50dc2d2732582f80e7d38c32aba87ba9";

    private static byte[] stringToBytes(String input) {
        byte[] string_as_bytes = password.getBytes(StandardCharsets.UTF_8);
        return string_as_bytes;
    }

    private static byte[] generateSecureRandom() {
        SecureRandom random = new SecureRandom();
        byte[] ran_bytes = new byte[SIZE];
        random.nextBytes(ran_bytes);
        return ran_bytes;
    }

    private static byte[] concatenateArrays(byte[] password, byte[] salt) {
        byte[] passwordSaltConcat = new byte[password.length + salt.length];
        System.arraycopy(password, 0, passwordSaltConcat, 0, password.length);
        System.arraycopy(salt, 0, passwordSaltConcat, password.length, salt.length);
        return passwordSaltConcat;
    }

    public static byte[] generateAESKey(String password, byte[] salt) {
        try {
            byte[] passwordBytes = stringToBytes(password);
            
            byte[] passwordSaltConcat = concatenateArrays(passwordBytes, salt);
            return hash200Times(passwordSaltConcat, HASH_ITERATIONS);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    private static byte[] hash200Times(byte[] input, int iterations) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = input;
        for (int i = 0; i < iterations; i++) {
            hash = digest.digest(hash);
        }
        return hash;
    }

    public static byte[] encrypt(byte[] input, byte[] key, byte[] iv) {
        try {
            
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");

            byte[] plaintext = addPadding(input);
            

            SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

            return cipher.doFinal(plaintext);
        } catch (Exception ex) {
            ex.printStackTrace();
        }
        return null;
    }

    public static byte[] addPadding(byte[] input) {
        int remainder = input.length % SIZE;
        int paddedLength = (remainder == 0) ? input.length + SIZE : input.length + (SIZE - remainder);

        byte[] paddedInput = new byte[paddedLength];
        System.arraycopy(input, 0, paddedInput, 0, input.length);
        paddedInput[input.length] = (byte) 0x80;

        return paddedInput;
    }

    private static BigInteger modExp(BigInteger base, BigInteger exponent, BigInteger modulus) {
    BigInteger result = BigInteger.ONE;

    BigInteger a = base;

    while (exponent.compareTo(BigInteger.ZERO) > 0) {
        if (exponent.testBit(0)) {
            result = (result.multiply(a)).mod(modulus);
        }
        a = (a.multiply(a)).mod(modulus);
        exponent = exponent.shiftRight(1);
    }
    return result;
    }

    private static String bytesToHex(byte[] bytes) {
    StringBuilder output_string = new StringBuilder();
    for (byte b : bytes) {
        output_string.append(String.format("%02x", b));
    }
    return output_string.toString();
    }

    private static void writeToFile(String filename, String data) throws IOException {
    Files.write(Paths.get(filename), stringToBytes(data)); 
}




    public static void main(String[] args) throws NoSuchAlgorithmException, IOException {
        if (args.length < 1) {
            System.err.println("File not found");
            System.exit(1);
        }

        String binaryFilename = args[0];
        byte[] salt = generateSecureRandom();
        byte[] aesKey = generateAESKey(password, salt);
        byte[] plaintext = Files.readAllBytes(Paths.get(binaryFilename));
        byte[] iv = generateSecureRandom();
        byte[] ciphertext = encrypt(plaintext, aesKey, iv);
        byte[] password_as_bytes = stringToBytes(password);

        BigInteger N = new BigInteger(RSA_MODULUS_HEX.replaceAll("\\s+", ""), 16);

        BigInteger e = BigInteger.valueOf(65537);

        BigInteger p = new BigInteger(1, password_as_bytes);

        BigInteger encrypted_password = modExp(p, e, N);

        String saltHex = bytesToHex(salt);
        String ivHex = bytesToHex(iv);
        String ciphertextHex = bytesToHex(ciphertext);
        String encryptedPasswordHex = encrypted_password.toString(16);

        writeToFile("Salt.txt", saltHex);
        writeToFile("IV.txt", ivHex);
        writeToFile("Encryption.txt", ciphertextHex);
        writeToFile("Password.txt", encryptedPasswordHex);

    }
}
