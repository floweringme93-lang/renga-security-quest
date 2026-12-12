import argparse
import hashlib
import json
import logging
import os
import shutil
import sys
import time
from datetime import datetime

try:
    import pythoncom
    import win32com.client
except ImportError:
    print("Ошибка: не установлена библиотека pywin32. Выполните: pip install pywin32")
    sys.exit(1)

REPORT_FILE = "report.json"
HASH_FILE = "report.sha256"
LOG_FILE = "audit.log"
BACKUP_DIR = "backups"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)


def get_renga_project():
    """Безопасное подключение к запущенной Renga и получение открытого проекта."""
    try:
        app = win32com.client.GetActiveObject("Renga.Application.1")
    except Exception:
        logging.error("Не удалось подключиться к Renga. Убедитесь, что программа запущена.")
        return None, None

    try:
        has_project = app.HasProject() if callable(getattr(app, "HasProject", None)) else app.HasProject
    except Exception:
        has_project = False

    if not has_project:
        logging.warning("В Renga не открыт ни один проект.")
        return app, None

    project = app.Project
    if project is None:
        logging.warning("Объект проекта недоступен.")
        return app, None

    return app, project


def find_property_guids_str(prop_manager, prop_name):
    """Поиск ВСЕХ строковых GUID пользовательского свойства с указанным именем (на случай дублей в проекте)."""
    if prop_manager is None:
        return []
    guids = []
    count = prop_manager.PropertyCount
    for i in range(count):
        guid_str = prop_manager.GetPropertyIdS(i)
        name = prop_manager.GetPropertyNameS(guid_str)
        if name and name.strip() == prop_name:
            guids.append(guid_str)
    return guids


def get_string_property_any(prop_container, prop_guids):
    """Безопасное чтение строкового свойства объекта по списку возможных GUID."""
    if prop_container is None or not prop_guids:
        return None
    for guid_str in prop_guids:
        if prop_container.ContainsS(guid_str):
            prop = prop_container.GetS(guid_str)
            if prop is None:
                continue
            try:
                has_val = prop.HasValue() if callable(getattr(prop, "HasValue", None)) else prop.HasValue
            except Exception:
                has_val = True
            if not has_val:
                continue
            try:
                return str(prop.GetStringValue())
            except Exception:
                continue
    return None


def set_string_property_any(prop_container, prop_guids, value: str):
    """Безопасная запись значения свойства по первому подходящему GUID из списка."""
    if not prop_guids:
        raise RuntimeError("Список GUID свойства пуст.")

    for guid_str in prop_guids:
        if prop_container.ContainsS(guid_str):
            prop = prop_container.GetS(guid_str)
            if prop is not None:
                prop.SetStringValue(value)
                return

    prop = prop_container.GetS(prop_guids[0])
    prop.SetStringValue(value)


def compute_canonical_sha256(data: dict) -> str:
    """Этап 3: Канонизация JSON и вычисление SHA-256 в нижнем регистре."""
    canonical_json = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest().lower()


def save_report_and_hash(report_data: dict):
    """Сохранение отчёта в UTF-8 без BOM и запись канонического SHA-256."""
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)

    digest = compute_canonical_sha256(report_data)
    with open(HASH_FILE, "w", encoding="utf-8") as f:
        f.write(digest)

    logging.info(f"Отчёт сохранён в {REPORT_FILE}, SHA-256 записан в {HASH_FILE}: {digest}")


def verify_integrity() -> bool:
    """Этап 3: Проверка целостности report.json по report.sha256."""
    if not os.path.exists(REPORT_FILE) or not os.path.exists(HASH_FILE):
        logging.error("Отсутствует файл отчёта или файл хеша.")
        print("[SECURITY ALERT] Отчет был скомпрометирован!")
        return False

    try:
        with open(REPORT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        with open(HASH_FILE, "r", encoding="utf-8") as f:
            expected_hash = f.read().strip().lower()
    except Exception as e:
        logging.error(f"Ошибка чтения/парсинга файлов отчёта: {e}")
        print("[SECURITY ALERT] Отчет был скомпрометирован!")
        return False

    actual_hash = compute_canonical_sha256(data)
    if actual_hash != expected_hash:
        print("[SECURITY ALERT] Отчет был скомпрометирован!")
        logging.critical(f"Несовпадение хешей! Ожидался: {expected_hash}, фактический: {actual_hash}")
        return False

    logging.info("Проверка целостности отчёта пройдена успешно (SHA-256 совпадает).")
    return True


def audit_model():
    """Этапы 1, 2, 3: Инвентаризация, поиск уязвимостей, генерация отчёта и хеша."""
    _, project = get_renga_project()
    if project is None:
        return

    try:
        model = project.Model
        prop_manager = project.PropertyManager
        objects = model.GetObjects()

        sec_guids = find_property_guids_str(prop_manager, "Security_Level")
        enc_guids = find_property_guids_str(prop_manager, "Encryption_Status")

        if not sec_guids:
            logging.warning("Пользовательское свойство 'Security_Level' отсутствует в проекте.")
            save_report_and_hash({"top_secret": [], "vulnerable_objects": []})
            return

        top_secret_list = []
        vulnerable_list = []

        for i in range(objects.Count):
            obj = objects.GetByIndex(i)
            prop_container = obj.GetProperties()
            sec_val = get_string_property_any(prop_container, sec_guids)

            if sec_val and sec_val.strip() == "Top_Secret":
                obj_id = int(obj.Id)
                raw_name = obj.Name.strip() if obj.Name else ""
                obj_name = raw_name if raw_name else f"Object_{obj_id}"

                logging.info(f"[Top_Secret] ID={obj_id}, Name='{obj_name}'")
                top_secret_list.append({"id": obj_id, "name": obj_name})

                enc_val = get_string_property_any(prop_container, enc_guids)
                is_vulnerable = (
                    enc_val is None
                    or enc_val.strip() == ""
                    or enc_val.strip().lower() == "none"
                )

                if is_vulnerable:
                    logging.warning(f"[VULNERABLE] ID={obj_id}, Name='{obj_name}', Encryption_Status={repr(enc_val)}")
                    vulnerable_list.append({
                        "id": obj_id,
                        "name": obj_name,
                        "issue": "Missing Encryption",
                    })

        report_data = {
            "top_secret": top_secret_list,
            "vulnerable_objects": vulnerable_list,
        }
        save_report_and_hash(report_data)
    except Exception as e:
        logging.exception(f"Ошибка COM API при аудите модели: {e}")


def backup_project(project) -> str:
    """Бонус: Создание резервной копии файла проекта .rnp перед изменением."""
    file_path = project.FilePath
    if not file_path or not os.path.exists(file_path):
        logging.warning("Проект ещё не сохранён на диск, резервная копия файла не создана.")
        return ""

    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = os.path.basename(file_path)
    backup_path = os.path.join(BACKUP_DIR, f"{timestamp}_{base_name}.bak")
    shutil.copy2(file_path, backup_path)
    logging.info(f"Создана резервная копия модели: {backup_path}")
    return backup_path


def validate_report_schema(data) -> bool:
    """Валидация структуры JSON согласно контракту."""
    if not isinstance(data, dict):
        return False
    if "top_secret" not in data or "vulnerable_objects" not in data:
        return False
    if not isinstance(data["top_secret"], list) or not isinstance(data["vulnerable_objects"], list):
        return False
    for item in data["vulnerable_objects"]:
        if not isinstance(item, dict):
            return False
        if not isinstance(item.get("id"), int) or not isinstance(item.get("name"), str):
            return False
        if item.get("issue") != "Missing Encryption":
            return False
    return True


def remediate():
    """Этап 4: Безопасное устранение уязвимостей с проверками и транзакцией IOperation."""
    if not verify_integrity():
        logging.error("Отказ в выполнении: нарушение целостности отчёта.")
        return

    with open(REPORT_FILE, "r", encoding="utf-8") as f:
        report_data = json.load(f)

    if not validate_report_schema(report_data):
        logging.error("Отказ в выполнении: report.json не соответствует контракту схемы.")
        return

    vulnerable_items = report_data["vulnerable_objects"]
    if not vulnerable_items:
        logging.info("Уязвимых объектов в отчёте нет. Изменения не требуются.")
        return

    _, project = get_renga_project()
    if project is None:
        return

    backup_project(project)

    try:
        model = project.Model
        prop_manager = project.PropertyManager
        objects = model.GetObjects()

        sec_guids = find_property_guids_str(prop_manager, "Security_Level")
        enc_guids = find_property_guids_str(prop_manager, "Encryption_Status")

        if not sec_guids or not enc_guids:
            logging.error("В проекте отсутствуют необходимые определения свойств (Security_Level / Encryption_Status).")
            return

        targets = []
        for item in vulnerable_items:
            obj_id = item["id"]
            try:
                obj = objects.GetById(obj_id)
            except Exception:
                obj = None

            if obj is None:
                logging.error(f"Отказ: объект ID={obj_id} из отчёта не найден в модели.")
                return

            prop_container = obj.GetProperties()
            sec_val = get_string_property_any(prop_container, sec_guids)
            if not sec_val or sec_val.strip() != "Top_Secret":
                logging.error(f"Отказ: объект ID={obj_id} не имеет Security_Level='Top_Secret' (текущее: {repr(sec_val)}).")
                return

            targets.append((obj, prop_container))

        operation = project.CreateOperation()
        operation.Start()
        try:
            changes_count = 0
            for obj, prop_container in targets:
                old_val = get_string_property_any(prop_container, enc_guids)

                if old_val and old_val.strip() == "AES-256":
                    logging.info(f"[SKIP / IDEMPOTENT] ID={obj.Id}: Encryption_Status уже равен 'AES-256'.")
                    continue

                set_string_property_any(prop_container, enc_guids, "AES-256")
                changes_count += 1
                logging.info(f"[REMEDIATED] ID={obj.Id}: Encryption_Status изменено: {repr(old_val)} -> 'AES-256'")

            operation.Apply()
            logging.info(f"Транзакция успешно применена. Обновлено объектов: {changes_count}.")
        except Exception as e:
            logging.exception(f"Ошибка при изменении свойств, транзакция отменена (не применена): {e}")
    except Exception as e:
        logging.exception(f"Ошибка COM API при исправлении модели: {e}")


def rollback_latest():
    """Бонус: Безопасный откат модели к самой первой (исходной) резервной копии."""
    if not os.path.exists(BACKUP_DIR):
        logging.error("Папка с резервными копиями не найдена.")
        return

    backups = sorted(os.listdir(BACKUP_DIR))
    if not backups:
        logging.error("Резервные копии отсутствуют.")
        return

    # Берём самый первый (исходный) бэкап до всех исправлений, а не последний уже исправленный
    initial_backup = os.path.join(BACKUP_DIR, backups[0])
    app, project = get_renga_project()
    if project is None or not project.FilePath:
        logging.error("Откройте целевой проект в Renga для выполнения отката.")
        return

    target_path = os.path.abspath(project.FilePath)
    try:
        app.CloseProject(True)
        # Небольшая пауза, чтобы Renga успела завершить закрытие и снять блокировку файла
        time.sleep(0.5)
        shutil.copy2(initial_backup, target_path)
        time.sleep(0.3)
        app.OpenProject(target_path)
        logging.info(f"Выполнен откат модели к исходной копии: {initial_backup}")
    except Exception as e:
        logging.error(f"Ошибка COM при автоматическом переоткрытии проекта ({e}). Файл {target_path} восстановлен из {initial_backup} — откройте его в Renga вручную.")


if __name__ == "__main__":
    pythoncom.CoInitialize()
    parser = argparse.ArgumentParser(description="Renga SDK: Security Quest")
    parser.add_argument(
        "mode",
        choices=["audit", "verify", "remediate", "rollback"],
        help="Режим работы: audit (Этапы 1-3), verify (Этап 3), remediate (Этап 4), rollback (Бонус)",
    )
    args = parser.parse_args()

    if args.mode == "audit":
        audit_model()
    elif args.mode == "verify":
        verify_integrity()
    elif args.mode == "remediate":
        remediate()
    elif args.mode == "rollback":
        rollback_latest()
