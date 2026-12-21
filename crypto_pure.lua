-- Pure Lua 5.1 AES-128-CBC, AES-128-GCM (NIST SP 800-38D, 12B/16B IV) and TNBU v1 codec.
-- Zero C dependencies: runs identically on OpenWrt 18.06 (Opal) and desktop Lua 5.1 / Lupa.
local M = {}

local byte, char, floor, concat = string.byte, string.char, math.floor, table.concat

-- Bitwise XOR: use luabitop if present, otherwise pure Lua 8-bit XOR.
local ok_bit, bitlib = pcall(require, "bit")
local bxor
if ok_bit and type(bitlib) == "table" and type(bitlib.bxor) == "function" then
    local _bxor = bitlib.bxor
    bxor = function(a, b) return _bxor(a, b) % 256 end
else
    bxor = function(a, b)
        local r, p = 0, 1
        while a > 0 or b > 0 do
            local aa, bb = a % 2, b % 2
            if aa ~= bb then r = r + p end
            a, b, p = (a - aa) / 2, (b - bb) / 2, p * 2
        end
        return r
    end
end

-- GF(2^8) helpers for FIPS-197 AES-128
local function xtime(a)
    a = a * 2
    if a >= 256 then a = bxor(a - 256, 0x1b) end
    return a
end

local function gmul(a, b)
    local p = 0
    while b > 0 do
        if b % 2 == 1 then p = bxor(p, a) end
        a = xtime(a)
        b = floor(b / 2)
    end
    return p
end

local SBOX, INV = {}, {}
do
    local function rotl8(x, n) return (x * 2^n) % 256 + floor(x / 2^(8 - n)) end
    local p, q = 1, 1
    repeat
        p = bxor(p, xtime(p))
        q = bxor(q, (q * 2) % 256)
        q = bxor(q, (q * 4) % 256)
        q = bxor(q, (q * 16) % 256)
        if q >= 128 then q = bxor(q, 0x09) end
        local s = bxor(bxor(bxor(bxor(q, rotl8(q, 1)), rotl8(q, 2)), rotl8(q, 3)), rotl8(q, 4))
        s = bxor(s, 0x63)
        SBOX[p], INV[s] = s, p
    until p == 1
    SBOX[0], INV[0x63] = 0x63, 0
end

local M2, M3, M9, M11, M13, M14 = {}, {}, {}, {}, {}, {}
for i = 0, 255 do
    M2[i], M3[i] = gmul(i, 2), gmul(i, 3)
    M9[i], M11[i], M13[i], M14[i] = gmul(i, 9), gmul(i, 11), gmul(i, 13), gmul(i, 14)
end

local function expand_key(key)
    if type(key) ~= "string" or #key ~= 16 then error("crypto: key must be 16 bytes") end
    local w = {byte(key, 1, 16)}
    local rcon = 1
    for i = 17, 176, 4 do
        local a, b, c, d = w[i - 4], w[i - 3], w[i - 2], w[i - 1]
        if (i - 1) % 16 == 0 then
            a, b, c, d = bxor(SBOX[b], rcon), SBOX[c], SBOX[d], SBOX[a]
            rcon = xtime(rcon)
        end
        w[i], w[i + 1] = bxor(w[i - 16], a), bxor(w[i - 15], b)
        w[i + 2], w[i + 3] = bxor(w[i - 14], c), bxor(w[i - 13], d)
    end
    return w
end

local function aes_encrypt_block(s, w)
    for i = 1, 16 do s[i] = bxor(s[i], w[i]) end
    for round = 1, 10 do
        local t = {
            SBOX[s[1]],  SBOX[s[6]],  SBOX[s[11]], SBOX[s[16]],
            SBOX[s[5]],  SBOX[s[10]], SBOX[s[15]], SBOX[s[4]],
            SBOX[s[9]],  SBOX[s[14]], SBOX[s[3]],  SBOX[s[8]],
            SBOX[s[13]], SBOX[s[2]],  SBOX[s[7]],  SBOX[s[12]],
        }
        local k = round * 16
        if round < 10 then
            for c = 0, 12, 4 do
                local a, b, cc, d = t[c + 1], t[c + 2], t[c + 3], t[c + 4]
                s[c + 1] = bxor(bxor(bxor(bxor(M2[a], M3[b]), cc), d), w[k + c + 1])
                s[c + 2] = bxor(bxor(bxor(bxor(a, M2[b]), M3[cc]), d), w[k + c + 2])
                s[c + 3] = bxor(bxor(bxor(bxor(a, b), M2[cc]), M3[d]), w[k + c + 3])
                s[c + 4] = bxor(bxor(bxor(bxor(M3[a], b), cc), M2[d]), w[k + c + 4])
            end
        else
            for i = 1, 16 do s[i] = bxor(t[i], w[k + i]) end
        end
    end
end

local function aes_decrypt_block(s, w)
    for i = 1, 16 do s[i] = bxor(s[i], w[160 + i]) end
    for round = 9, 0, -1 do
        local t = {
            INV[s[1]],  INV[s[14]], INV[s[11]], INV[s[8]],
            INV[s[5]],  INV[s[2]],  INV[s[15]], INV[s[12]],
            INV[s[9]],  INV[s[6]],  INV[s[3]],  INV[s[16]],
            INV[s[13]], INV[s[10]], INV[s[7]],  INV[s[4]],
        }
        local k = round * 16
        for i = 1, 16 do t[i] = bxor(t[i], w[k + i]) end
        if round > 0 then
            for c = 0, 12, 4 do
                local a, b, cc, d = t[c + 1], t[c + 2], t[c + 3], t[c + 4]
                s[c + 1] = bxor(bxor(bxor(M14[a], M11[b]), M13[cc]), M9[d])
                s[c + 2] = bxor(bxor(bxor(M9[a], M14[b]), M11[cc]), M13[d])
                s[c + 3] = bxor(bxor(bxor(M13[a], M9[b]), M14[cc]), M11[d])
                s[c + 4] = bxor(bxor(bxor(M11[a], M13[b]), M9[cc]), M14[d])
            end
        else
            for i = 1, 16 do s[i] = t[i] end
        end
    end
end

local function bytes_to_str(t)
    return char(t[1],t[2],t[3],t[4],t[5],t[6],t[7],t[8],
                t[9],t[10],t[11],t[12],t[13],t[14],t[15],t[16])
end

function M.hex_to_bin(hex)
    if type(hex) ~= "string" or #hex % 2 ~= 0 or not hex:match("^[0-9a-fA-F]*$") then
        error("crypto: invalid hex string")
    end
    return (hex:gsub("..", function(h) return char(tonumber(h, 16)) end))
end

function M.bin_to_hex(bin)
    return (bin:gsub(".", function(c) return string.format("%02x", byte(c)) end))
end

function M.random_bytes(n)
    local f = io.open("/dev/urandom", "rb")
    if f then
        local d = f:read(n)
        f:close()
        if d and #d == n then return d end
    end
    -- Fallback for non-POSIX environments when caller didn't supply an IV
    local out = {}
    for i = 1, n do out[i] = char(math.random(0, 255)) end
    return concat(out)
end

-- AES-128-CBC with PKCS#7 padding
function M.cbc_encrypt(key, iv, plaintext)
    if #iv ~= 16 then error("crypto: CBC IV must be 16 bytes") end
    local pad_len = 16 - (#plaintext % 16)
    local data = plaintext .. string.rep(char(pad_len), pad_len)
    local w = expand_key(key)
    local prev = {byte(iv, 1, 16)}
    local out = {}
    for pos = 1, #data, 16 do
        local s = {byte(data, pos, pos + 15)}
        for i = 1, 16 do s[i] = bxor(s[i], prev[i]) end
        aes_encrypt_block(s, w)
        out[#out + 1] = bytes_to_str(s)
        prev = s
    end
    return concat(out)
end

function M.cbc_decrypt(key, iv, ciphertext)
    if #iv ~= 16 then error("crypto: CBC IV must be 16 bytes") end
    if #ciphertext == 0 or #ciphertext % 16 ~= 0 then
        error("crypto: CBC ciphertext length invalid")
    end
    local w = expand_key(key)
    local prev = {byte(iv, 1, 16)}
    local out = {}
    for pos = 1, #ciphertext, 16 do
        local c = {byte(ciphertext, pos, pos + 15)}
        local s = {c[1],c[2],c[3],c[4],c[5],c[6],c[7],c[8],
                   c[9],c[10],c[11],c[12],c[13],c[14],c[15],c[16]}
        aes_decrypt_block(s, w)
        for i = 1, 16 do s[i] = bxor(s[i], prev[i]) end
        out[#out + 1] = bytes_to_str(s)
        prev = c
    end
    local padded = concat(out)
    local pad_len = byte(padded, #padded)
    if not pad_len or pad_len < 1 or pad_len > 16 or pad_len > #padded then
        error("crypto: invalid PKCS7 padding")
    end
    for i = #padded - pad_len + 1, #padded do
        if byte(padded, i) ~= pad_len then error("crypto: invalid PKCS7 padding") end
    end
    return padded:sub(1, #padded - pad_len)
end

-- GF(2^128) multiplication for GHASH (NIST SP 800-38D Algorithm 1)
local POW2 = {128, 64, 32, 16, 8, 4, 2, 1}

local function gf128_mul(X, Y)
    local Z = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
    local V = {Y[1],Y[2],Y[3],Y[4],Y[5],Y[6],Y[7],Y[8],
               Y[9],Y[10],Y[11],Y[12],Y[13],Y[14],Y[15],Y[16]}
    for b = 1, 16 do
        local xb = X[b]
        for bit_idx = 1, 8 do
            local mask = POW2[bit_idx]
            if floor(xb / mask) % 2 == 1 then
                for k = 1, 16 do Z[k] = bxor(Z[k], V[k]) end
            end
            local lsb = V[16] % 2
            for k = 16, 2, -1 do
                V[k] = floor(V[k] / 2) + (V[k - 1] % 2) * 128
            end
            V[1] = floor(V[1] / 2)
            if lsb == 1 then V[1] = bxor(V[1], 0xe1) end
        end
    end
    return Z
end

local function ghash(H, data)
    local Y = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
    local len = #data
    for pos = 1, len, 16 do
        for i = 1, 16 do
            local idx = pos + i - 1
            if idx <= len then Y[i] = bxor(Y[i], byte(data, idx)) end
        end
        Y = gf128_mul(Y, H)
    end
    return Y
end

local function uint64_be(n)
    local hi = floor(n / 4294967296)
    local lo = n - hi * 4294967296
    return char(
        floor(hi / 16777216) % 256, floor(hi / 65536) % 256, floor(hi / 256) % 256, hi % 256,
        floor(lo / 16777216) % 256, floor(lo / 65536) % 256, floor(lo / 256) % 256, lo % 256
    )
end

local function pad16(s)
    local rem = #s % 16
    if rem == 0 then return s end
    return s .. string.rep("\0", 16 - rem)
end

local function inc32(cb)
    local out = {cb[1],cb[2],cb[3],cb[4],cb[5],cb[6],cb[7],cb[8],
                 cb[9],cb[10],cb[11],cb[12],cb[13],cb[14],cb[15],cb[16]}
    for i = 16, 13, -1 do
        out[i] = (out[i] + 1) % 256
        if out[i] ~= 0 then break end
    end
    return out
end

local function gcm_j0(H, iv)
    if #iv == 12 then
        local t = {byte(iv, 1, 12)}
        t[13], t[14], t[15], t[16] = 0, 0, 0, 1
        return t
    end
    local block = pad16(iv) .. string.rep("\0", 8) .. uint64_be(#iv * 8)
    return ghash(H, block)
end

local function gctr(w, icb, data)
    if #data == 0 then return "" end
    local cb = icb
    local out = {}
    local len = #data
    for pos = 1, len, 16 do
        local ks = {cb[1],cb[2],cb[3],cb[4],cb[5],cb[6],cb[7],cb[8],
                    cb[9],cb[10],cb[11],cb[12],cb[13],cb[14],cb[15],cb[16]}
        aes_encrypt_block(ks, w)
        local n = math.min(16, len - pos + 1)
        local chunk = {}
        for i = 1, n do chunk[i] = char(bxor(byte(data, pos + i - 1), ks[i])) end
        out[#out + 1] = concat(chunk)
        cb = inc32(cb)
    end
    return concat(out)
end

-- AES-128-GCM encrypt: returns ciphertext, 16-byte tag
function M.gcm_encrypt(key, iv, plaintext, aad)
    aad = aad or ""
    if #iv == 0 then error("crypto: GCM IV cannot be empty") end
    local w = expand_key(key)
    local H = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
    aes_encrypt_block(H, w)
    local J0 = gcm_j0(H, iv)
    local ct = gctr(w, inc32(J0), plaintext)
    local auth_in = pad16(aad) .. pad16(ct) .. uint64_be(#aad * 8) .. uint64_be(#ct * 8)
    local S = ghash(H, auth_in)
    local e_j0 = {J0[1],J0[2],J0[3],J0[4],J0[5],J0[6],J0[7],J0[8],
                  J0[9],J0[10],J0[11],J0[12],J0[13],J0[14],J0[15],J0[16]}
    aes_encrypt_block(e_j0, w)
    local tag = {}
    for i = 1, 16 do tag[i] = bxor(S[i], e_j0[i]) end
    return ct, bytes_to_str(tag)
end

-- AES-128-GCM decrypt: verifies tag before returning plaintext
function M.gcm_decrypt(key, iv, ciphertext, tag, aad)
    aad = aad or ""
    if #iv == 0 then error("crypto: GCM IV cannot be empty") end
    if type(tag) ~= "string" or #tag ~= 16 then error("crypto: GCM tag must be 16 bytes") end
    local w = expand_key(key)
    local H = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
    aes_encrypt_block(H, w)
    local J0 = gcm_j0(H, iv)
    local auth_in = pad16(aad) .. pad16(ciphertext) .. uint64_be(#aad * 8) .. uint64_be(#ciphertext * 8)
    local S = ghash(H, auth_in)
    local e_j0 = {J0[1],J0[2],J0[3],J0[4],J0[5],J0[6],J0[7],J0[8],
                  J0[9],J0[10],J0[11],J0[12],J0[13],J0[14],J0[15],J0[16]}
    aes_encrypt_block(e_j0, w)
    local diff = 0
    for i = 1, 16 do
        local exp = bxor(S[i], e_j0[i])
        if exp ~= byte(tag, i) then diff = diff + 1 end
    end
    if diff ~= 0 then error("crypto: GCM authentication tag mismatch") end
    return gctr(w, inc32(J0), ciphertext)
end

-- TNBU v1 binary packet codec
M.FLAG_ENCRYPTED  = 0x01
M.FLAG_COMPRESSED = 0x02
M.FLAG_SNAPPY     = 0x04
M.FLAG_GCM        = 0x08

local function uint32_be(n)
    return char(floor(n / 16777216) % 256, floor(n / 65536) % 256, floor(n / 256) % 256, n % 256)
end

local function uint16_be(n)
    return char(floor(n / 256) % 256, n % 256)
end

local function parse_uint32_be(s, pos)
    local a, b, c, d = byte(s, pos, pos + 3)
    return a * 16777216 + b * 65536 + c * 256 + d
end

local function parse_uint16_be(s, pos)
    local a, b = byte(s, pos, pos + 1)
    return a * 256 + b
end

local function mac_to_bin(mac)
    local hex = (mac or ""):gsub(":", ""):gsub("-", "")
    if #hex ~= 12 or not hex:match("^[0-9a-fA-F]+$") then error("tnbu: invalid MAC") end
    return M.hex_to_bin(hex)
end

function M.tnbu_encode(json_str, st, iv)
    local key = M.hex_to_bin(st.authkey)
    iv = iv or M.random_bytes(16)
    if #iv ~= 16 then error("tnbu: IV must be 16 bytes") end
    local mac_bin = mac_to_bin(st.mac)
    local use_gcm = st.use_gcm == true
    local flags = use_gcm and (M.FLAG_ENCRYPTED + M.FLAG_GCM) or M.FLAG_ENCRYPTED
    local prefix = "TNBU" .. uint32_be(1) .. mac_bin .. uint16_be(flags) .. iv .. uint32_be(1)
    if use_gcm then
        local aad = prefix .. uint32_be(#json_str + 16)
        local ct, tag = M.gcm_encrypt(key, iv, json_str, aad)
        return aad .. ct .. tag
    else
        local ct = M.cbc_encrypt(key, iv, json_str)
        return prefix .. uint32_be(#ct) .. ct
    end
end

function M.tnbu_decode(raw, st, inflate_fn)
    if type(raw) ~= "string" or #raw < 40 then error("tnbu: packet too short") end
    if raw:sub(1, 4) ~= "TNBU" then error("tnbu: bad magic") end
    local flags = parse_uint16_be(raw, 15)
    local iv = raw:sub(17, 32)
    local payload_len = parse_uint32_be(raw, 37)
    if #raw < 40 + payload_len then error("tnbu: truncated payload") end
    -- Never accept unencrypted controller responses
    if flags % 2 == 0 then error("tnbu: refusing unencrypted response") end
    if floor(flags / M.FLAG_SNAPPY) % 2 == 1 then error("tnbu: snappy compression unsupported") end

    local key = M.hex_to_bin(st.authkey)
    local body = raw:sub(41, 40 + payload_len)
    local plain
    if floor(flags / M.FLAG_GCM) % 2 == 1 then
        if #body < 16 then error("tnbu: GCM payload too short") end
        local aad = raw:sub(1, 40)
        local ct = body:sub(1, #body - 16)
        local tag = body:sub(#body - 15)
        plain = M.gcm_decrypt(key, iv, ct, tag, aad)
    else
        plain = M.cbc_decrypt(key, iv, body)
    end

    if floor(flags / M.FLAG_COMPRESSED) % 2 == 1 then
        if type(inflate_fn) ~= "function" then error("tnbu: compressed response without inflate_fn") end
        plain = inflate_fn(plain)
    end
    return plain, flags
end

return M
