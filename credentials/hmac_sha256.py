# HMAC-SHA-256 implementation

from credentials.sha256 import sha256

def hmac_sha256(key, message):

    # We convert text input to bytes before processing it.
    if type(key) == str:
        key = key.encode("utf-8")

    if type(message) == str:
        message = message.encode("utf-8")

    # SHA-256 processes data in 512-bit blocks.
    # We divide by 8 to get the block size in bytes.
    block_size = 512 // 8

    #We prepare the key to match the SHA-256 block size.
    #if the key is longer than 64 bytes, we hash it first
    if len(key) > block_size:
        key = sha256(key)

    # If the key is shorter than 64 bytes, we add zero bytes.
    if len(key) < block_size:
        key = key + b'\x00' * (block_size - len(key))


    #We create ipad using 0x36 repeated 64 times
    ipad = bytes([0x36] * block_size)

    #We create opad using 0x5C repeated 64 times
    opad = bytes([0x5C] * block_size)

    # We XOR each byte of the key with ipad.
    key_ipad = b''

    for i in range(block_size):
        value = key[i] ^ ipad[i]
        key_ipad = key_ipad + bytes([value])

    #We XOR each byte of the key with opad.
    key_opad = b''

    for i in range(block_size):
        value = key[i] ^ opad[i]
        key_opad = key_opad + bytes([value])

    # We calculate the first hash using the key with ipad and the message.
    first_hash = sha256(key_ipad + message)

    # We calculate the final hash using the key with opad and the first hash.
    final_hash = sha256(key_opad + first_hash)
    return final_hash