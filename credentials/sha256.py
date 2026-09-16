# SHA-256 implementation 
 
# We start with the eight initial hash values used by SHA-256 
# Each value is 32 bits 
H_INITIAL = [ 
    0x6A09E667, 
    0xBB67AE85, 
    0x3C6EF372, 
    0xA54FF53A, 
    0x510E527F, 
    0x9B05688C, 
    0x1F83D9AB, 
    0x5BE0CD19 
] 
# These are the 64 constants used in the 64 SHA-256 rounds 
K = [ 
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5, 
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA, 
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967, 
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070, 
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3, 
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2 
] 
 
 
# We rotate a 32-bit value to the right by n positions. 
def rotr(x, n): 
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF 
 
# We use the Choose function during each SHA-256 round. 
def Ch(x, y, z): 
    return (x & y) ^ ((~x) & z) 
 
# We use the Majority function during each SHA-256 round. 
def Maj(x, y, z): 
    return (x & y) ^ (x & z) ^ (y & z) 
 
# These two functions are used in the main compression rounds. 
def Sigma0(x): 
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22) 
 
 
def Sigma1(x): 
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25) 
 
 
# These two functions are used to build the message schedule. 
def sigma0(x): 
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3) 
 
 
def sigma1(x): 
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10) 
 
 
def sha256(message): 
 
    # We convert text input to bytes before processing it. 
    if isinstance(message, str): 
        message = message.encode("utf-8") 
 
 
    #Pad the message 
    original_length = len(message) * 8 
 
    # We add the 1 bit and zeros 
    message += b'\x80' 
 
    # We keep adding zero bytes until the length becomes 448 mod 512 bit  
    while (len(message) % 64) != 56: 
        message += b'\x00' 
 
    # We add the message length in the final 64 bits. 
    length_bytes = b'' 
    for i in range(7, -1, -1): 
        length_bytes += bytes([(original_length >> (i * 8)) & 0xFF]) 
    message += length_bytes 
 
    #Initialize the hash state 
    H0, H1, H2, H3, H4, H5, H6, H7 = H_INITIAL 
 
    #Process each 512-bit block 
    for block_start in range(0, len(message), 64): 
 
        block = message[block_start:block_start + 64] 
 
        #We create 64 words for the message schedule 
        W = [0] * 64 
 
        #The first 16 words come directly from the current message block 
        for t in range(16): 
 
            start = t * 4 
            W[t] = ( 
                (block[start] << 24) 
                | (block[start + 1] << 16) 
                | (block[start + 2] << 8) 
                | block[start + 3] 
            ) 
 
        #calculate the remaining words from the previous words. 
        for t in range(16, 64): 
 
            W[t] = (sigma1(W[t - 2])+ W[t - 7]+ sigma0(W[t - 15])+ W[t - 16]) & 0xFFFFFFFF 
 
        #Prepare the 64 rounds 
        # We start the working variables with the current hash values 
        a = H0 
        b = H1 
        c = H2 
        d = H3 
        e = H4 
        f = H5 
        g = H6 
        h = H7 
 
        #Perform the 64 rounds 
        for t in range(64): 
            # We calculate the two temporary values for this round. 
            T1 = ( h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t]) & 0xFFFFFFFF 
            T2 = (Sigma0(a) + Maj(a, b, c)) & 0xFFFFFFFF 
 
            # We update for the next round 
            h = g 
            g = f 
            f = e 
            e = (d + T1) & 0xFFFFFFFF 
            d = c 
            c = b 
            b = a 
            a = (T1 + T2) & 0xFFFFFFFF 
 
        #Update the state 
        # We add the result to the hash values 
        H0 = (H0 + a) & 0xFFFFFFFF 
        H1 = (H1 + b) & 0xFFFFFFFF 
        H2 = (H2 + c) & 0xFFFFFFFF 
        H3 = (H3 + d) & 0xFFFFFFFF 
        H4 = (H4 + e) & 0xFFFFFFFF 
        H5 = (H5 + f) & 0xFFFFFFFF 
        H6 = (H6 + g) & 0xFFFFFFFF 
        H7 = (H7 + h) & 0xFFFFFFFF 
 
    digest = ( 
        bytes([(H0 >> 24) & 0xFF, (H0 >> 16) & 0xFF, (H0 >> 8) & 0xFF, H0 & 0xFF]) # we ues Big-Endian 
        + bytes([(H1 >> 24) & 0xFF, (H1 >> 16) & 0xFF, (H1 >> 8) & 0xFF, H1 & 0xFF]) 
        + bytes([(H2 >> 24) & 0xFF, (H2 >> 16) & 0xFF, (H2 >> 8) & 0xFF, H2 & 0xFF]) 
        + bytes([(H3 >> 24) & 0xFF, (H3 >> 16) & 0xFF, (H3 >> 8) & 0xFF, H3 & 0xFF]) 
        + bytes([(H4 >> 24) & 0xFF, (H4 >> 16) & 0xFF, (H4 >> 8) & 0xFF, H4 & 0xFF]) 
        + bytes([(H5 >> 24) & 0xFF, (H5 >> 16) & 0xFF, (H5 >> 8) & 0xFF, H5 & 0xFF]) 
        + bytes([(H6 >> 24) & 0xFF, (H6 >> 16) & 0xFF, (H6 >> 8) & 0xFF, H6 & 0xFF]) 
        + bytes([(H7 >> 24) & 0xFF, (H7 >> 16) & 0xFF, (H7 >> 8) & 0xFF, H7 & 0xFF]) 
    ) 
    return digest