from Crypto.PublicKey import RSA
import random
import math
import hashlib


def generate_key(output_filename: str, nr_bits: int) -> None:
    """
    Function to generate the public and private keys and write them to files.
    :param output_filename: filename for the keyfiles
    :param nr_bits: number of bits
    :return:
    """

    n, e, d, p, q = 0, 65537, -1, 0, 0
    while d == -1:
        pair_of_primes = list()
        while len(pair_of_primes) < 2:
            potential_prime = getPotentialPrime(int(nr_bits/2))

            if rabin_miller_test(potential_prime):
                pair_of_primes.append(potential_prime)

        # for par in pair_of_primes:
        #     print(par)

        p = pair_of_primes[0]
        q = pair_of_primes[1]
        n=p*q
        phi = (p-1)*(q-1)
        if math.gcd(phi, e) == 1:
            d = extEuclideanAlgo(phi, e)

    private_key = RSA.construct((n, e, d, p, q))
    private_key_pem = private_key.exportKey()
    open('{}_pr.pem'.format(output_filename), 'wb').write(private_key_pem)

    public_key = RSA.construct((n, e))
    public_key_pem = public_key.exportKey()
    open('{}_pu.pem'.format(output_filename), 'wb').write(public_key_pem)

def encrypt(content: bytes, key_path: str, nonce: str) -> bytes:

    # Read the key file
    read_key = open('{}.pem'.format(key_path), 'rb').read()
    key = RSA.import_key(read_key)
    n = key.n
    e = key.e

    "1. Length checking"
    hLen = 20 # hLen = SHA1 output length = 160 bits (20 bytes)
    k = math.ceil(n.bit_length()/8) # k denotes the length in octets of the RSA modulus n
    mLen = len(content)
    blocks = [content]
    ciphertext = b''
    if mLen > (k - 2*hLen - 2):
        print("message too long, need to split in blocks")
        blocks = []
        for i in range(0, mLen, k - 2*hLen - 2):
            blocks.append(content[i:min(mLen, k - 2*hLen - 2)])

    "2. EME-OAEP encoding"
    for message in blocks:
        PS = b'\0' * (k - mLen - 2*hLen - 2)
        lHash = "da39a3ee5e6b4b0d3255bfef95601890afd80709" # hex string, when L = ""
        DB = bytes.fromhex(lHash) + PS + bytes.fromhex("01") + message

        random_octet_seed = nonce
        while len(random_octet_seed) < hLen:  # in case nonce is too short
            random_octet_seed += nonce
        random_octet_seed = bytes(random_octet_seed[0:hLen], 'utf-8')

        dbMask = MGF(random_octet_seed, k - hLen - 1)
        maskedDB = XOR(DB, dbMask)
        seedMask = MGF(maskedDB, hLen)
        maskedSeed = XOR(random_octet_seed, seedMask)
        EM = b'\0' + maskedSeed + maskedDB

        "3.  RSA encryption:"

        m = int.from_bytes(EM, 'big')
        c = RSAEP(n, e, m)
        C = c.to_bytes(k, 'big')
        ciphertext += C

    return ciphertext


def decrypt(content: bytes, key_path: str, nonce: str) -> bytes:
    # TODO: Implement decryption of RSA

    # Read the key file
    read_key = open('{}.pem'.format(key_path), 'rb').read()
    key = RSA.import_key(read_key)
    n = key.n
    d = key.d

    "1. Length checking"
    hLen = 20  # hLen = SHA1 output length = 160 bits (20 bytes)
    k = math.ceil(n.bit_length() / 8)  # k denotes the length in octets of the RSA modulus n
    mLen = len(content)
    blocks = [content]
    plaintext = b''
    if mLen > k:
        print("message too long, need to split in blocks")
        blocks = []
        for i in range(0, mLen, k):
            blocks.append(content[i:min(mLen, k)])

    "RSA decryption"
    for cipher_block in blocks:

        c = int.from_bytes(cipher_block, 'big')
        m = RSADP(n, d, c)
        EM = m.to_bytes(k, 'big')

        "3. EME-OAEP decoding"
        maskedDB = EM[hLen+1:len(EM)]
        maskedSeed = EM[1:hLen+1]
        Y = EM[0:1]

        seedMask = MGF(maskedDB, hLen)
        seed = XOR(maskedSeed, seedMask)
        dbMask = MGF(seed, k - hLen - 1)
        DB = XOR(maskedDB, dbMask)
        M = DB.find(b'\x01')
        M = DB[M+1:]

        plaintext += M

    return plaintext

def MGF(seed: bytes, length: int):
    """
    Mask_generation_function (https://en.wikipedia.org/wiki/Mask_generation_function)
    :param seed: random octet string
    :param length: length
    :return:
    """
    T = b""
    counter = 0
    while len(T) < length:
        C = int.to_bytes(counter, 4, 'big')
        T += hashlib.sha1(seed + C).digest() # we use SHA1
        counter += 1
    return T[:length]

def RSAEP(n, e, m: int) -> int:
    """
    the RSAEP encryption primitive (RFC8017, Section 5.1.1)
    :param n: n from RSA public key
    :param e: e from RSA public key
    :param m: message representative, an integer between 0 and n - 1
    :return: ciphertext representative, an integer between 0 and n - 1
    """
    if 0 < m and m < (n-1):
        return efficientMod(m, e, n)
    else:
        print("message representative out of range")

def RSADP(n, d, c) -> int:
    """
    RSADP decryption primitive (RFC8017, Section 5.1.2)
    :param n: n
    :param d: d
    :param c: ciphertext representative, an integer between 0 and n - 1
    :return: message representative, an integer between 0 and n - 1
    """
    return efficientMod(c, d, n)

def XOR(first: bytes, second: bytes) -> bytes:
    """
    Standard XOR operation function
    :param first: first bytes object
    :param second: second bytes object
    :return: xor(first, second)
    """
    return bytes(first[i] ^ second[i] for i in range(min(len(first), len(second))))

def extEuclideanAlgo(phi: int, e: int):
    """
    Extended Euclidean Algorithm
    :param phi: phi
    :param e: e (from RSA key generation)
    :return: d (for RSA key generation)
    """

    def _extEuclideanAlgo(__r: int, _r: int, __w: int, _w: int):
        """
        Recursive algorithm to calculate inverse of e.
        :param __r: r-1
        :param _r: r0
        :param __w: w-1
        :param _w: w0
        :return: inverse of e.
        """

        r_i = __r % _r
        q_i = __r // _r
        w_i = __w - q_i * _w

        if r_i == 1:
            return w_i
        return _extEuclideanAlgo(_r, r_i, _w, w_i)

    __r = phi
    _r = e
    __w = 0
    _w = 1

    return _extEuclideanAlgo(__r, _r, __w, _w)

def getPotentialPrime(nr_bits: int) -> int:
    """
    Function to get a random (large) number, for our prime generation.
    :param nr_bits: number of bits
    :return: random number (that hopefully is prime)
    """
    random_prime = random.randrange((2**(nr_bits-1))+1, (2**nr_bits) - 1, 2)
    return random_prime

def rabin_miller_test(n: int) -> bool :
    """
    Rabin-Miller primality test.
    :param n: number to be tested for primality
    :return: False if not prime, True if (potentially) prime
    """
    # Find integers k, q, with k > 0, q odd, so that (n – 1) = (2^k)q ;
    q = n-1
    k = 0
    while (q % 2 == 0):
        q = q//2
        k += 1

    for i in range(40):
        # Select a random integer a, 1 < a < n – 1 ;
        a = random.randint(2, n-2)
        a__q = efficientMod(a, q, n)
        # if a^q mod n = 1 then return (“n potentially prime") ;
        if a__q == 1 or a__q == (n-1):
            continue

        for j in range(0, k):
            a__2jq = efficientMod(a, efficientMod(2, j, 1)*q, n)
            # if (a^(2jq) mod n = n – 1) then return (“n potentially prime") ;
            if a__2jq == n-1:
                break
        else:
            return False
    return True

def decToBin(n: int) -> bin:
    """
    Converts integers to binary.

    Parameters:
        n: int, the integer that needs to be converted to a binary number.

    Returns:
        binary: bin, the binary number.
    """
    return bin(n).replace('0b', "")

def efficientMod(a: int, b: int, n: int) -> int:
    """
    Calculates efficient the module of a number that is powered.

    Parameters:
        a: int, the base number of the power
        b: int, the power number of the power
        n: int, the modulo number

    returns:
        f: int, the calculated modulo
    """
    bins = decToBin(b)
    b = []
    for binn in bins:
        b.append(binn)
    f = 1
    for i in range(0, len(b)):
        f = (f*f) % n
        if b[i] == "1":
            f = (f*a) % n
    return f


if __name__ == "__main__":

    # generate_key("cns_flaskr", 2048)

    # d = extEuclideanAlgo(160, 7)
    # c = encrypt(b'this is some text to test RSA', "test_pu", "a")
    # d = decrypt(c, "test_pri", "a")
    # print(c)
    # print(d)
    generate_key("key", 2048)
    a = rabin_miller_test(102533248867005831047316047338673851228677670232630633860795842523127781017145190232001133549096752318905476064525312909630251470453710034818791715793118194454934092271346432605617203666947107205160502159653254809658472363537930346437480356036606069529796002304995759819858291335962954590483452334737786154329)
    print(a)
    # privateKey = "MIICXAIBAAKBgGyKOLL+NAjchvr/Nu+g7Un4vD4lL+4098wW70mD2gPndI7ywrL6CPekVuSDCiuiGHsBRSsIkqGNzeaeeKnSjizupU87wu6casqXJb3QWgvSJf88jbRSYYUwJlut27S47jkYI1W+9LvfDInYoMA5vhPp+/MC15ZUBDj/2ZWDlJS5AgMBAAECgYAYlEB8wDYWX6ItisftAftaSfqO9CrjfZkz3Wm4syQWyD5L9MuEbjzDn7KRst8FvIJgsIvyT9Gsxgj/lZlrk6PgWwxaiAe1F6QTzxp5VRbtYtBVWN6Kj8BQjZbPOH+Vv4vfkb08/81nwDwhugzbMjBJhRlvJnfKr/6eXDH3PJYm1QJBAJYLr2xNr7Phwkmb86FrbIwm7pg5Z7uLUphNIIjwSqSp/Hjtg7J2nW5/M0ancVJjP5HbpvQc2Wvr6eSD19/4oecCQQC5L2RK/rAPIwLU6FOrYgNgdkGghOI02CiousWMim7w9pysg09QZaHesTfCau0vOaV85yUpXRrZ5LE+Ed+uG4BfAkEAhwuDWr3c+tChVjD3qPwPmWDc88MO+vwdXZhlRPrIo8Wex5Q2KSSa8z2m/9tqohVTvMpuTF2+zmRpgdOsMxgLVwJBAKCEYtPatfM47tBr3XKVz8WCW9putMEHiR7QXkI3EHkP2rhyTYKrxcaJKIL+Oj+QIVEF7qFPEeJDKBtcVN3O+tMCQFwxMhH9FIx8GGwO+lbukA73Ntj+t2wM8LNY6eu4XIP6XBEyCVwbLj4OgSHsRhpHqhxwWP84AFxo/OvvLMDZgqY="
    # publicKey = "MIGeMA0GCSqGSIb3DQEBAQUAA4GMADCBiAKBgGyKOLL+NAjchvr/Nu+g7Un4vD4lL+4098wW70mD2gPndI7ywrL6CPekVuSDCiuiGHsBRSsIkqGNzeaeeKnSjizupU87wu6casqXJb3QWgvSJf88jbRSYYUwJlut27S47jkYI1W+9LvfDInYoMA5vhPp+/MC15ZUBDj/2ZWDlJS5AgMBAAE="
    # x = 0
    # nonce = 'a' * x #(x=needed length nonce)
    # plaintext = 'this is some text to test RSA'
    # ciphertext = b'?\x11\x88\xfe*\x9c\xe6\x00\x1c\xc9b\x8byy\x18\x0c<\xc5\x16\xe5\xf2Ds\x87o\xa0\xa9\x03\xbd\\\xc0\x91\'\xd7\x94\xed\xf98\r \x1eD\xe6\xdf\x13\x96q\xd0\xcc\xa4\x82\xa6\xb6s\xf2\xf5]X\xff\x1e8\x12\xa2 \xa5\xac\xf4\xbe\x05D\x97\xe6\x86H\x18-:\xa0\xc7\xfcvNI\x8b\x83Y\xd3\xff\xaf%\xf1\x83\xec\xa2\xd1\xf6D\xaf\xf7bY|\x18\xe7\xb2\xf5\xf2"y\r\x96\x98\x8cX\x13\xa7\xba\xc4+\xd8\xa0\xe3m#f\x16\xac\xb9'