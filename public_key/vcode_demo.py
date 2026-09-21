from varification_code import varification_code, memory
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

layla_pk = bytes(range(32))
omar_pk  = bytes(range(32, 64))
fake_pk  = bytes([0xFF] * 32)

# symmetry of the varification code 
c1 = varification_code(layla_pk, "layla", omar_pk, "omar")
c2 = varification_code(omar_pk, "omar", layla_pk, "layla")
print(c1, c2, c1 == c2)                 # must be True

# the fake key should result in a different code
c3 = varification_code(fake_pk, "omar", layla_pk, "layla")
print(c1 != c3)                         # must be True

#  different encoding types like NFC or NFD  should produce the same code
c4 = varification_code(layla_pk, "layla", omar_pk, "ren\u00e9")
c5 = varification_code(layla_pk, "layla", omar_pk, "rene\u0301")
print(c4 == c5)                         # must be True

m = memory()
print(m.change_detect("omar", omar_pk)) # "new"
m.value("omar", omar_pk, c1)
print(m.change_detect("omar", omar_pk)) # "match"
print(m.change_detect("omar", fake_pk)) # "key changed"