import unicodedata
from credentials.sha256 import sha256
key_len=32
# turning the username in byte strings 
# we do it to normalize the encoding of the name so that the same inputs give us the same code
def encode_username(name):
    n=unicodedata.normalize("NFC",name)
    r=n.encode("utf-8")
    if len(r)>0xFFFF:
        raise ValueError("username is too long")
    return len(r).to_bytes(2,"big")+r #this prevents different variable lenght concat 
#ensures the key length is fixed
def encode_pkey(pkey):
    if len(pkey)!=key_len:
        raise ValueError(...)
    return len(pkey).to_bytes(2,"big")+pkey
def verification_code(pk_a,id_a,pk_b,id_b):
    min_pk=min(pk_a,pk_b)
    max_pk=max(pk_a,pk_b)
    min_id=min(id_a,id_b)
    max_id=max(id_a,id_b)
    #we determine the ordering based on the min and max so the code is symmetric
    #code(A,B) will equal code(B,A)
    h=sha256(f"{min_pk}{max_pk}{min_id}{max_id}")
    value = int.from_bytes(h[:3], "big") >> 4   # top 20 bits
    value %= 1_000_000
    s = f"{value:06d}"
    return f"{s[:3]} {s[3:]}"



