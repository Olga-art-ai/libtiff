#!/usr/bin/env python3
"""Security Gate для CI/CD.

Читает XML-отчёт Cppcheck и завершает шаг сборки с кодом 1,
если найден хотя бы один дефект критического класса CWE.
Иначе завершается с кодом 0 (сборка зелёная).

Запуск: python3 .github/scripts/gate.py cppcheck.xml
"""

import sys
import xml.etree.ElementTree as ET

# Диагностика Cppcheck -> класс CWE, который она означает.
# В список включены только критичные классы (память, переполнения, UB).
CRITICAL = {
    "arrayIndexOutOfBounds": "CWE-788",   # выход за границу массива
    "bufferAccessOutOfBounds": "CWE-787",  # запись за границей буфера
    "bufferAccessOutOfBoundsRead": "CWE-125",
    "doubleFree": "CWE-415",               # двойное освобождение
    "useAfterFree": "CWE-416",             # использование после освобождения
    "nullPointer": "CWE-476",              # разыменование NULL
    "integerOverflow": "CWE-190",          # целочисленное переполнение
    "integerOverflowCond": "CWE-190",
}


def main(path: str) -> int:
    tree = ET.parse(path)
    hits = []

    for err in tree.getroot().iter("error"):
        # Интересуют только ошибки (error), а не style/warning/portability
        if err.get("severity") != "error":
            continue
        cwe = CRITICAL.get(err.get("id", ""))
        if not cwe:
            continue
        loc = err.find("location")
        file = loc.get("file") if loc is not None else err.get("file0", "?")
        line = loc.get("line") if loc is not None else "?"
        hits.append(f"  {file}:{line}  {err.get('id')}  ({cwe})  {err.get('msg')}")

    if hits:
        print("SECURITY GATE: FAILED")
        print(f"Критических дефектов: {len(hits)}")
        print("\n".join(hits))
        return 1

    print("SECURITY GATE: PASSED — критических дефектов не найдено")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
