import json
import os
import unittest
from security_quest import (
    REPORT_FILE,
    HASH_FILE,
    compute_canonical_sha256,
    validate_report_schema,
    get_renga_project,
    find_property_guids_str,
    get_string_property_any,
)


class TestSecurityQuest(unittest.TestCase):
    def test_01_files_exist(self):
        self.assertTrue(os.path.exists(REPORT_FILE), "Файл report.json не найден")
        self.assertTrue(os.path.exists(HASH_FILE), "Файл report.sha256 не найден")

    def test_02_json_schema_and_utf8(self):
        with open(REPORT_FILE, "rb") as f:
            raw = f.read()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "Обнаружен UTF-8 BOM в report.json")
        data = json.loads(raw.decode("utf-8"))
        self.assertTrue(validate_report_schema(data), "Нарушен контракт схемы report.json")

    def test_03_sha256_integrity(self):
        with open(REPORT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        with open(HASH_FILE, "r", encoding="utf-8") as f:
            stored_hash = f.read().strip()
        self.assertEqual(stored_hash, compute_canonical_sha256(data), "Хеш SHA-256 не совпадает")

    def test_04_model_consistency(self):
        """Проверка модели Renga на появление лишних Top_Secret объектов или ручное изменение свойств."""
        _, project = get_renga_project()
        if project is None:
            self.skipTest("Renga не запущена — проверка живой модели пропущена")

        with open(REPORT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        reported_ids = {item["id"] for item in data["top_secret"]}
        objects = project.Model.GetObjects()
        sec_guids = find_property_guids_str(project.PropertyManager, "Security_Level")

        actual_ids = set()
        for i in range(objects.Count):
            obj = objects.GetByIndex(i)
            val = get_string_property_any(obj.GetProperties(), sec_guids)
            if val and val.strip() == "Top_Secret":
                actual_ids.add(int(obj.Id))

        self.assertEqual(
            reported_ids,
            actual_ids,
            f"Расхождение состава секретных объектов в модели! Отчёт: {reported_ids}, Модель: {actual_ids}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
