"""
Завдання 1. Перевірка унікальності паролів за допомогою фільтра Блума.

Паролі передаються у фільтр як звичайні рядки, без попереднього хешування.
Хеш-функції використовуються лише всередині фільтра, щоб визначити,
які біти бітового масиву відповідають рядку. Самі паролі ніде не зберігаються.
"""

import hashlib


class BloomFilter:
    """Фільтр Блума на компактному бітовому масиві (1 біт на позицію)."""

    def __init__(self, size: int, num_hashes: int):
        if not isinstance(size, int) or size <= 0:
            raise ValueError("size має бути додатним цілим числом")
        if not isinstance(num_hashes, int) or num_hashes <= 0:
            raise ValueError("num_hashes має бути додатним цілим числом")

        self.size = size
        self.num_hashes = num_hashes
        # bytearray, у якому кожен байт зберігає 8 бітів — мінімум пам'яті
        self.bit_array = bytearray((size + 7) // 8)

    def _positions(self, item: str):
        """Повертає num_hashes позицій у бітовому масиві для рядка item.

        Використовується подвійне хешування (Kirsch–Mitzenmacher):
        h_i(x) = h1(x) + i * h2(x). Достатньо одного виклику MD5 на елемент.
        """
        digest = hashlib.md5(item.encode("utf-8")).digest()
        h1 = int.from_bytes(digest[:8], "big")
        h2 = int.from_bytes(digest[8:], "big") | 1  # непарне, щоб кроки не збігались
        for i in range(self.num_hashes):
            yield (h1 + i * h2) % self.size

    def _get_bit(self, pos: int) -> bool:
        return bool(self.bit_array[pos >> 3] & (1 << (pos & 7)))

    def _set_bit(self, pos: int) -> None:
        self.bit_array[pos >> 3] |= 1 << (pos & 7)

    def add(self, item: str) -> None:
        """Додає рядок до фільтра. Некоректні значення ігноруються."""
        if not _is_valid(item):
            return
        for pos in self._positions(item):
            self._set_bit(pos)

    def contains(self, item: str) -> bool:
        """True — елемент, імовірно, вже є у фільтрі; False — точно немає."""
        if not _is_valid(item):
            return False
        return all(self._get_bit(pos) for pos in self._positions(item))

    def __contains__(self, item: str) -> bool:
        return self.contains(item)


def _is_valid(value) -> bool:
    """Пароль має бути непорожнім рядком (не лише з пробілів)."""
    return isinstance(value, str) and value.strip() != ""


def check_password_uniqueness(bloom: BloomFilter, passwords) -> dict:
    """Перевіряє список паролів і повертає словник {пароль: статус}."""
    results = {}
    for password in passwords:
        if not _is_valid(password):
            results[password] = "некоректне значення"
        elif bloom.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")
