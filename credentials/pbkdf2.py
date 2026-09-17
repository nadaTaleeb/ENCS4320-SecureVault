# PBKDF2-HMAC-SHA-256 implementation
from credentials.hmac_sha256 import hmac_sha256


def pbkdf2_hmac_sha256(password, salt, iterations, key_length):

    # We convert string inputs to bytes
    if type(password) == str:
        password = password.encode("utf-8")

    if type(salt) == str:
        salt = salt.encode("utf-8")

    #check number of iterations 
    if iterations < 1:
        raise ValueError("Iterations must be at least 1")

    #check key length
    if key_length < 1:
        raise ValueError("Key length must be greater than 0")

    hash_length = 256 // 8
    number_of_blocks = (key_length + hash_length - 1) // hash_length


    #We start with an empty derived key
    derived_key = b""

    for block_index in range(1, number_of_blocks + 1):

        byte1 = (block_index >> 24) & 0xFF #big endian  
        byte2 = (block_index >> 16) & 0xFF
        byte3 = (block_index >> 8) & 0xFF
        byte4 = block_index & 0xFF

        block_number = bytes([byte1, byte2, byte3, byte4])

        # U1 = HMAC(password, salt || block_number)
        U = hmac_sha256(password, salt + block_number)
        result_block = U

        for iteration in range(2, iterations + 1):

            #U = HMAC(password, U-1)
            U = hmac_sha256(password, U)
            xor_result  = b""

            for i in range(hash_length):
                value = result_block[i] ^ U[i]
                xor_result  = xor_result  + bytes([value])

            result_block = xor_result 

        derived_key = derived_key + result_block

    #return requested number of bytes
    return derived_key[:key_length]