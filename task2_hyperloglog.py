"""
Завдання 2. Порівняння продуктивності HyperLogLog із точним підрахунком
унікальних IP-адрес у лог-файлі lms-stage-access.log.

Запуск:
    python task2_hyperloglog.py                       # шукає lms-stage-access.log поруч
    python task2_hyperloglog.py path/to/file.log      # власний шлях до файлу
"""

import ipaddress
import json
import math
import mmh3
import re
import sys
import time
from pathlib import Path

DEFAULT_LOG = Path(__file__).with_name("lms-stage-access.log")

# Запасний варіант для рядків не у форматі JSON (наприклад, звичайний nginx-лог)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


# ---------------------------------------------------------------------------
# Завантаження даних
# ---------------------------------------------------------------------------
def _extract_ip(line: str):
    """Повертає коректну IP-адресу з рядка лога або None."""
    line = line.strip()
    if not line:
        return None

    candidate = None
    if line.startswith("{"):
        try:
            record = json.loads(line)
            candidate = record.get("remote_addr") or record.get("ip")
        except (json.JSONDecodeError, AttributeError):
            candidate = None
    if candidate is None:
        match = IP_REGEX.search(line)
        candidate = match.group(0) if match else None

    if not isinstance(candidate, str):
        return None
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def load_ips(path):
    """Генератор IP-адрес: читає файл построково, некоректні рядки пропускає.

    Файл не завантажується в пам'ять повністю, тому підходить для великих логів.
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            ip = _extract_ip(line)
            if ip is not None:
                yield ip


# ---------------------------------------------------------------------------
# Точний підрахунок
# ---------------------------------------------------------------------------
def exact_count(ips) -> int:
    """Точна кількість унікальних IP-адрес через set."""
    unique = set()
    for ip in ips:
        unique.add(ip)
    return len(unique)


# ---------------------------------------------------------------------------
# HyperLogLog
# ---------------------------------------------------------------------------
class HyperLogLog:
    """Наближений підрахунок кардинальності. Похибка ≈ 1.04 / sqrt(2^p)."""

    def __init__(self, p: int = 14):
        if not 4 <= p <= 16:
            raise ValueError("p має бути в межах 4..16")
        self.p = p
        self.m = 1 << p
        self.registers = bytearray(self.m)
        self.alpha = self._get_alpha()
        self.small_range_correction = 5 * self.m / 2

    def _get_alpha(self) -> float:
        if self.m == 16:
            return 0.673
        if self.m == 32:
            return 0.697
        if self.m == 64:
            return 0.709
        return 0.7213 / (1 + 1.079 / self.m)

    def add(self, item: str) -> None:
        x = mmh3.hash(item, signed=False)          # 32-бітний хеш
        j = x & (self.m - 1)                       # молодші p бітів — номер регістра
        w = x >> self.p                            # решта (32 - p) бітів
        rank = (32 - self.p) - w.bit_length() + 1  # позиція першої одиниці
        if rank > self.registers[j]:
            self.registers[j] = rank

    def count(self) -> float:
        z = sum(2.0 ** -r for r in self.registers)
        estimate = self.alpha * self.m * self.m / z

        if estimate <= self.small_range_correction:
            zeros = self.registers.count(0)
            if zeros:
                return self.m * math.log(self.m / zeros)  # лінійний підрахунок
        return estimate


def hll_count(ips, p: int = 14) -> float:
    hll = HyperLogLog(p)
    for ip in ips:
        hll.add(ip)
    return hll.count()


# ---------------------------------------------------------------------------
# Порівняння
# ---------------------------------------------------------------------------
def print_table(exact_value, exact_time, hll_value, hll_time) -> None:
    rows = [
        ("Унікальні елементи", f"{exact_value:.1f}", f"{hll_value:.1f}"),
        ("Час виконання (сек.)", f"{exact_time:.4f}", f"{hll_time:.4f}"),
    ]
    headers = ("", "Точний підрахунок", "HyperLogLog")
    widths = [max(len(r[i]) for r in rows + [headers]) for i in range(3)]

    print("Результати порівняння:")
    print(f"{headers[0]:<{widths[0]}}  {headers[1]:>{widths[1]}}  {headers[2]:>{widths[2]}}")
    for label, a, b in rows:
        print(f"{label:<{widths[0]}}  {a:>{widths[1]}}  {b:>{widths[2]}}")


def main() -> None:
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_LOG
    if not log_path.exists():
        sys.exit(f"Файл не знайдено: {log_path}")

    # Кожен метод сам читає файл потоком, тому пам'ять не залежить від розміру лога
    start = time.perf_counter()
    exact_value = exact_count(load_ips(log_path))
    exact_time = time.perf_counter() - start

    start = time.perf_counter()
    hll_value = hll_count(load_ips(log_path))
    hll_time = time.perf_counter() - start

    print_table(exact_value, exact_time, hll_value, hll_time)

    if exact_value:
        error = abs(hll_value - exact_value) / exact_value * 100
        print(f"\nВідносна похибка HyperLogLog: {error:.2f}%")


if __name__ == "__main__":
    main()
