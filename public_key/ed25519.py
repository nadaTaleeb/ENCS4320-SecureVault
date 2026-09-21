from hashlib import sha512
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, P - 2, P)) % P
gy = (4 * pow(5, P - 2, P)) % P
def recover_x(y, sign):
    yy = (y * y) % P
    u = (yy - 1) % P
    v = (_d * yy + 1) % P
    x = pow(u * pow(v, P - 2, P) % P, (P + 3) // 8, P)
    if (x * x - u * pow(v, P - 2, P)) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if (x * x - u * pow(v, P - 2, P)) % P != 0:
        raise ValueError("Point is not on curve")
    if (x & 1) != sign:
        x = P - x
    return x


gx=recover_x(gy,0)
g=(gx,gy)
def addition(p1,p2):
    x1,y1=p1
    x2,y2=p2
    #identity handling 
    if x1==0 and y1==1: #if p1 is an identity 
        return p2
    if x2==0 and y2==1: #if p2 is an identity
        return p1
    temp=(_d*x1*x2*y1*y2)%P
    temp1=pow(1+temp,P-2,P)
    temp2=pow(1-temp,P-2,P)
    x3=(x1*y2+x2*y1)%P*temp1%P
    y3=(y1*y2+x1*x2)%P*temp2%P
    return (x3,y3)
def double(p1):
    return addition(p1,p1)
def mult(k,point):
    result=(0,1)
    current=point
    while k>0:
        if k & 1:
            result=addition(result,current)
        current=double(current)
        k>>=1
    return result
def encode(p):
    x,y=p
    b=bytearray((y%P).to_bytes(32,"little"))
    b[31] |= (x&1)<<7
    return bytes(b)
def decode(data):
    if len(data) != 32:
        raise ValueError("Point must be 32 bytes")
    b=bytearray(data)
    sign =(b[31]&0x80)>>7
    b[31]&=0x7F
    y=int.from_bytes(b,"little")
    if y >= P:
        raise ValueError("Non-canonical y coordinate")
    x=recover_x(y,sign)
    return(x,y)

def generate_keypair(seed):
    h=sha512(seed).digest() #the hash returns 64 bytes
    s=bytearray(h[:32]) #take the first 32 bytes
    s[0]&=248 #set the lowest three bits to zero
    s[31]&=127 #set top bit of byte 31 to zero
    s[31]|=64 # set second top bit of byte 31 to one
    scalar=int.from_bytes(s,"little")
    p_key=encode(mult(scalar,g))
    return p_key
def sign(seed,message):
    h=sha512(seed).digest()
    s=bytearray(h[:32]) #take the first 32 bytes
    s[0]&=248 #set the lowest three bits to zero
    s[31]&=127 #set top bit of byte 31 to zero
    s[31]|=64 # set second top bit of byte 31 to one
    scalar=int.from_bytes(s,"little")
    A_bytes = encode(mult(scalar, g))
    #nonce will be hash of the upper most 32 bytes of h and the message
    #the nonce is determinitic but unpredicatable without the seed and reproducible 
    nonce=int.from_bytes(sha512(h[32:]+message).digest(),"little")%L
    nonce_bytes=encode(mult(nonce,g))
    k = int.from_bytes(sha512(nonce_bytes + A_bytes + message).digest(), "little") % L    
    S=(nonce+k*scalar)%L
    return nonce_bytes+ S.to_bytes(32,"little")

def verify(key,message,sig):
    if len(sig)!=64 or len(key)!=32:   #checking if lengths of the sig and key are correct
        return False
    try:
        A=decode(key) #decoding the key into curve points
        R=decode(sig[:32]) #decoding the nonce into curve point
    except ValueError:
        return False

    S = int.from_bytes(sig[32:],"little") # S=(r+k*a)mod L  so a valid signature would be S<L
    if S >=L: #checking if the signature is valid to pevent malleability 
        return False
    k = int.from_bytes(sha512(sig[:32]+key+message).digest(),"little")%L
    left=mult(S,g) # left=S*g=(r+k*a mod L)*G
    right=addition(R,mult(k,A)) #(r+k*a)*G verifier's side
    return left==right


