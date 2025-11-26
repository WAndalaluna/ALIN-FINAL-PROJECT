import hashlib
from typing import List, Tuple

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MOD = 26
MATRIX_SIZE = 3  # 3x3 Hill matrix


def _clean_text(text: str) -> str:
    return "".join(c for c in text.upper() if c.isalpha())


def _egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, y, x = _egcd(b % a, a)
    return g, x - (b // a) * y, y


def _modinv(a: int, m: int = MOD) -> int:
    a %= m
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError(f"No modular inverse for {a} under mod {m}")
    return x % m


def _hash_password(password: str) -> bytes:
    return hashlib.sha256(password.encode("utf-8")).digest()


def _bytes_to_initial_matrix(data: bytes) -> List[List[int]]:
    needed = MATRIX_SIZE * MATRIX_SIZE
    extended = data
    while len(extended) < needed:
        extended += hashlib.sha256(extended).digest()
    flat = [b % MOD for b in extended[:needed]]
    matrix = [flat[i * MATRIX_SIZE:(i + 1) * MATRIX_SIZE] for i in range(MATRIX_SIZE)]
    return matrix


def _determinant_mod(matrix: List[List[int]], m: int = MOD) -> int:
    # Only for 3x3
    a, b, c = matrix[0]
    d, e, f = matrix[1]
    g, h, i = matrix[2]
    det = (
        a * (e * i - f * h)
        - b * (d * i - f * g)
        + c * (d * h - e * g)
    )
    return det % m


def _is_invertible(matrix: List[List[int]]) -> bool:
    from math import gcd
    det = _determinant_mod(matrix)
    return gcd(det, MOD) == 1


def _apply_elementary_row_ops(matrix: List[List[int]], ops_seed: bytes) -> List[List[int]]:
    # Use bytes to perform deterministic row operations until invertible or attempts exhausted
    mat = [row[:] for row in matrix]
    idx = 0
    attempts = 0
    while not _is_invertible(mat) and attempts < 200:  # cap attempts
        b = ops_seed[idx % len(ops_seed)]
        r1 = b % MATRIX_SIZE
        r2 = (b // MATRIX_SIZE) % MATRIX_SIZE
        if r1 == r2:
            r2 = (r2 + 1) % MATRIX_SIZE
        op_type = (b // 16) % 3  # 0 swap, 1 add, 2 scale
        if op_type == 0:  # swap
            mat[r1], mat[r2] = mat[r2], mat[r1]
        elif op_type == 1:  # add row r2 * k to r1
            k = (b % MOD) or 1
            mat[r1] = [(mat[r1][j] + k * mat[r2][j]) % MOD for j in range(MATRIX_SIZE)]
        else:  # scale row r1 by k (ensure invertible scalar)
            k = (b % MOD) or 1
            from math import gcd
            if gcd(k, MOD) == 1:
                mat[r1] = [(k * mat[r1][j]) % MOD for j in range(MATRIX_SIZE)]
        idx += 1
        attempts += 1
    if not _is_invertible(mat):
        raise ValueError("Failed to derive invertible key matrix from password")
    return mat


def derive_key_matrix(password: str) -> List[List[int]]:
    seed = _hash_password(password)
    base = _bytes_to_initial_matrix(seed)
    key = _apply_elementary_row_ops(base, seed)
    return key


def _matrix_mod_inverse(matrix: List[List[int]], m: int = MOD) -> List[List[int]]:
    # Gauss-Jordan over Z_m
    n = len(matrix)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(matrix)]
    # Forward elimination
    for col in range(n):
        # Find pivot
        pivot = None
        for r in range(col, n):
            if aug[r][col] % m != 0:
                from math import gcd
                if gcd(aug[r][col], m) == 1:
                    pivot = r
                    break
        if pivot is None:
            raise ValueError("Matrix not invertible (pivot not found)")
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_pivot = _modinv(aug[col][col], m)
        aug[col] = [(x * inv_pivot) % m for x in aug[col]]
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col] % m
            if factor != 0:
                aug[r] = [
                    (aug[r][c] - factor * aug[col][c]) % m for c in range(2 * n)
                ]
    inverse = [row[n:] for row in aug]
    return inverse


def _text_to_numbers(text: str) -> List[int]:
    return [ALPHA.index(c) for c in text]


def _numbers_to_text(nums: List[int]) -> str:
    return "".join(ALPHA[n % MOD] for n in nums)


def hill_encrypt(plaintext: str, password: str) -> Tuple[str, List[List[int]]]:
    key = derive_key_matrix(password)
    clean = _clean_text(plaintext)
    if not clean:
        return "", key
    block_size = MATRIX_SIZE
    # pad
    while len(clean) % block_size != 0:
        clean += "X"
    nums = _text_to_numbers(clean)
    cipher_nums = []
    for i in range(0, len(nums), block_size):
        block = nums[i:i + block_size]
        # matrix multiply
        for r in range(block_size):
            val = sum(key[r][c] * block[c] for c in range(block_size)) % MOD
            cipher_nums.append(val)
    ciphertext = _numbers_to_text(cipher_nums)
    return ciphertext, key


def hill_decrypt(ciphertext: str, password: str) -> Tuple[str, List[List[int]]]:
    key = derive_key_matrix(password)
    inv_key = _matrix_mod_inverse(key)
    clean = _clean_text(ciphertext)
    if not clean:
        return "", key
    nums = _text_to_numbers(clean)
    plain_nums = []
    block_size = MATRIX_SIZE
    for i in range(0, len(nums), block_size):
        block = nums[i:i + block_size]
        for r in range(block_size):
            val = sum(inv_key[r][c] * block[c] for c in range(block_size)) % MOD
            plain_nums.append(val)
    plaintext = _numbers_to_text(plain_nums)
    return plaintext.rstrip("X"), key

__all__ = [
    "hill_encrypt",
    "hill_decrypt",
    "derive_key_matrix",
]
