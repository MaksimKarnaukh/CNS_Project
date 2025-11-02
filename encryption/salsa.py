
import math
import hashlib

def salsa20(content: bytes, key: str, nonce: bytes) -> bytes:
    key = hashlib.sha256(key.encode()).hexdigest()  # 256-bit key (hex)
    c = 0 # integer counter for p
    nonce = nonce.hex()
    rounds = 20

    states = []  # list of matrix states (with different p (=counter))

    nrOfNeededStates = math.ceil(len(content) / 64)  # assuming key is 64 bytes

    for state in range(nrOfNeededStates):
        p = []
        cToBytes = c.to_bytes(8, 'little')
        for i in range(0, 8, 4):
            p.append(cToBytes[i:i + 4].hex())
        initial_state = [
            int('61707865', 16), int(swapEndian(key[0:8]), 16), int(swapEndian(key[8:16]), 16),
            int(swapEndian(key[16:24]), 16),
            int(swapEndian(key[24:32]), 16), int('3320646e', 16), int(swapEndian(nonce[0:8]), 16),
            int(swapEndian(nonce[8:16]), 16),
            int(swapEndian(p[0]), 16), int(swapEndian(p[1]), 16), int('79622d32', 16),
            int(swapEndian(key[32:40]), 16),
            int(swapEndian(key[40:48]), 16), int(swapEndian(key[48:56]), 16), int(swapEndian(key[56:64]), 16),
            int('6b206574', 16)
        ]  # 4x4 state matrix

        final_state = initial_state[:]  # final_state

        for i in range(0, rounds, 2):
            # columns
            final_state = applyQR(0, 4, 8, 12, final_state)
            final_state = applyQR(5, 9, 13, 1, final_state)
            final_state = applyQR(10, 14, 2, 6, final_state)
            final_state = applyQR(15, 3, 7, 11, final_state)
            # rows
            final_state = applyQR(0, 1, 2, 3, final_state)
            final_state = applyQR(5, 6, 7, 4, final_state)
            final_state = applyQR(10, 11, 8, 9, final_state)
            final_state = applyQR(15, 12, 13, 14, final_state)

        result = []  # result = initial + final state
        for i in range(16):
            result.append(int(swapEndian(hex((initial_state[i] + final_state[i]) % (2 ** 32))[2:]), 16))
        states.append(result)
        c += 1 # increase int counter with 1 for next state matrix

    content = content.hex()
    splitted_content = [content[i:i + 128] for i in range(0, len(content), 128)]
    ciphertext = ''
    for i, split in enumerate(splitted_content):
        state = ''
        for dec in states[i]:
            temp_dec = hex(dec)[2:]
            for m in range(8 - len(temp_dec)):
                temp_dec = "0" + temp_dec
            state += temp_dec

        _ciphertext = hex((int(split, 16) ^ int(state[0:len(split)], 16)))[2:]
        if len(_ciphertext) % 2 != 0:  # anders bij oneven aantal hex characters, geeft error
            ciphertext += "0"
        ciphertext += _ciphertext

    return bytes.fromhex(ciphertext)


def encrypt(content: bytes, key: str, nonce: bytes) -> bytes:
    return salsa20(content, key, nonce)


def decrypt(content: bytes, key: str, nonce: bytes) -> bytes:
    return salsa20(content, key, nonce)


def swapEndian(_hexstring):
    """
    Swaps endianness
    :param _hexstring: hexadecimal number in string format
    :return: hex number with endianness swapped
    """
    hexstring = _hexstring

    if len(hexstring) >= 2:
        if hexstring[0:2] == "0x":
            hexstring = hexstring[2:]
    for i in range(0, 8 - len(hexstring)):
        hexstring = "0" + hexstring
    ba = bytearray.fromhex(hexstring)
    ba.reverse()
    return ba.hex()


def rotl(a, shift, bitCount=32):  # https://en.wikipedia.org/wiki/Circular_shift
    """
    Left rotate a by shift bits (left circular shift)
    :param a: value
    :param shift: amount of bits to shift
    :param bitCount: total bit count (usually 32)
    :return:
    """
    return (a << shift) % (1 << bitCount) | (a >> (bitCount - shift))


def QR(x0, x1, x2, x3):
    """
    Quarter round function
    :param x0: word 1
    :param x1: word 2
    :param x2: word 3
    :param x3: word 4
    :return: tuple (y0,y1,y2,y3)
    """
    y1 = x1 ^ (rotl((x0 + x3) % (2 ** 32), 7))
    y2 = x2 ^ (rotl((y1 + x0) % (2 ** 32), 9))
    y3 = x3 ^ (rotl((y2 + y1) % (2 ** 32), 13))
    y0 = x0 ^ (rotl((y3 + y2) % (2 ** 32), 18))
    return y0, y1, y2, y3


def applyQR(i1, i2, i3, i4, final_state):
    """
    :param i1: first index
    :param i2: second index
    :param i3: third index
    :param i4: fourth index
    :param final_state: final 4x4 state matrix
    :return:
    """
    t = QR(final_state[i1], final_state[i2], final_state[i3], final_state[i4])
    final_state[i1] = t[0]
    final_state[i2] = t[1]
    final_state[i3] = t[2]
    final_state[i4] = t[3]
    return final_state
