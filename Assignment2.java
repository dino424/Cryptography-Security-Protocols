import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

public class Assignment2 {
    private static final String ELG_MODULUS_HEX =
        "b59dd795 68817b4b 9f678982 2d22594f 376e6a9a bc024184 6de426e5 dd8f6edd" +
        "ef00b465 f38f509b 2b183510 64704fe7 5f012fa3 46c5e2c4 42d7c99e ac79b2bc" +
        "8a202c98 327b9681 6cb80426 98ed3734 643c4c05 164e739c b72fba24 f6156b6f" +
        "47a7300e f778c378 ea301e11 41a6b25d 48f19242 68c62ee8 dd313474 5cdf7323";

    private static final String ELG_GENERATOR_HEX =
        "44ec9d52 c8f9189e 49cd7c70 253c2eb3 154dd4f0 8467a64a 0267c9de fe4119f2" +
        "e373388c fa350a4e 66e432d6 38ccdc58 eb703e31 d4c84e50 398f9f91 677e8864" +
        "1a2d2f61 57e2f4ec 538088dc f5940b05 3c622e53 bab0b4e8 4b1465f5 738f5496" +
        "64bd7430 961d3e5a 2e7bceb6 2418db74 7386a58f f267a993 9833beef b7a6fd68";

    private static byte[] stringToBytes(String input) {
        byte[] string_as_bytes = input.getBytes(StandardCharsets.UTF_8);
        return string_as_bytes;
    }

    private static byte[] generateRandomBytes() {
        SecureRandom random = new SecureRandom();
        byte[] randombytes = new byte[RANDOM_BYTE_SIZE - 1];
        random.nextBytes(randombytes);
        return randombytes;
    }
    
    private static BigInteger generateRandomBigInt(BigInteger limit) {
        SecureRandom random = new SecureRandom();
        BigInteger value;
        do {
            value = new BigInteger(limit.bitLength(), random);
        } while (value.compareTo(BigInteger.ONE) <= 0 || value.compareTo(limit) >= 0);
        return value;
    }


    private static byte[] concatenateArrays(byte[] password, byte[] salt) {
        byte[] passwordSaltConcat = new byte[password.length + salt.length];
        System.arraycopy(password, 0, passwordSaltConcat, 0, password.length);
        System.arraycopy(salt, 0, passwordSaltConcat, password.length, salt.length);
        return passwordSaltConcat;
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
    
    private static void writeToFile(String filename, String data) throws IOException {
        Files.write(Paths.get(filename), stringToBytes(data)); 
    }

    private static byte[] hashFunc(byte[] input) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = input;
        hash = digest.digest(hash);
        return hash;
    }

    private static BigInteger[] extendedGcd(BigInteger a, BigInteger b){
        if (b.equals(BigInteger.ZERO)){
            BigInteger x = BigInteger.ONE;
            BigInteger y = BigInteger.ZERO;
            return new BigInteger[] {a, BigInteger.ONE, BigInteger.ZERO};
        }
        BigInteger[] vals = extendedGcd(b,a.mod(b));
        BigInteger gcd = vals[0];
        BigInteger x1 = vals[1]; 
        BigInteger y1 = vals[2];

       
        BigInteger x = y1;
        BigInteger y = x1.subtract(a.divide(b).multiply(y1));
        return new  BigInteger[] {gcd, x, y};
    }

    public static BigInteger modInverse(BigInteger base, BigInteger modulus){
        BigInteger[] vals = extendedGcd(base, modulus);
        BigInteger gcd = vals[0];
        BigInteger secretKey = vals[1];
        if (!gcd.equals(BigInteger.ONE)) {
            throw new ArithmeticException("No modular inverse for " + base + " mod " + modulus);
        } else {
            return secretKey.mod(modulus);

        }
    }

    public static void main(String[] args) throws NoSuchAlgorithmException, IOException {
        byte[] classBytes = Files.readAllBytes(Paths.get("Assignment2.class"));

        byte[] hashBytes = hashFunc(classBytes);
        BigInteger hashOfMessage = new BigInteger(1, hashBytes);

        BigInteger p = new BigInteger(ELG_MODULUS_HEX.replaceAll("\\s+", ""), 16);
        BigInteger g = new BigInteger(ELG_GENERATOR_HEX.replaceAll("\\s+", ""), 16);

        BigInteger pMinus1 = p.subtract(BigInteger.ONE);
        BigInteger secretKey = generateRandomBigInt(pMinus1);

        BigInteger publicKey = modExp(g, secretKey, p);
        writeToFile("y.txt", publicKey.toString(16));

        BigInteger ephemeralKey;
        do {
            ephemeralKey= generateRandomBigInt(pMinus1);
        } while (!extendedGcd(ephemeralKey, pMinus1)[0].equals(BigInteger.ONE));

        BigInteger r = modExp(g, ephemeralKey, p);

        BigInteger ephemeralKeyInv = modInverse(ephemeralKey, pMinus1);

        BigInteger HrMod = hashOfMessage.mod(pMinus1);
        BigInteger xrMod = secretKey.multiply(r).mod(pMinus1);
        BigInteger a = HrMod.subtract(xrMod).mod(pMinus1);
        BigInteger s = a.multiply(ephemeralKeyInv).mod(pMinus1);

        while (s.equals(BigInteger.ZERO)) {
            do {
                ephemeralKey= generateRandomBigInt(pMinus1);
            } while (!extendedGcd(ephemeralKey, pMinus1)[0].equals(BigInteger.ONE));
            r = modExp(g, ephemeralKey, p);
            ephemeralKeyInv = modInverse(ephemeralKey, pMinus1);
            HrMod = hashOfMessage.mod(pMinus1);
            xrMod = secretKey.multiply(r).mod(pMinus1);
            a = HrMod.subtract(xrMod).mod(pMinus1);
            s = a.multiply(ephemeralKeyInv).mod(pMinus1);
        }

        if (r.compareTo(BigInteger.ZERO) <= 0 || r.compareTo(p) >= 0) {
            throw new RuntimeException("r out of range");
        }
        if (s.compareTo(BigInteger.ZERO) <= 0 || s.compareTo(pMinus1) >= 0) {
            throw new RuntimeException("s out of range");
        }

        writeToFile("r.txt", r.toString(16));
        writeToFile("s.txt", s.toString(16));

        System.out.println("Signature generated. Files: y.txt, r.txt, s.txt");
    }
}
