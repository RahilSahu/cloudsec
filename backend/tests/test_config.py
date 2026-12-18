"""Settings: URLs built from Docker password files."""
import pytest



def test_settings_build_urls_from_password_files(tmp_path, monkeypatch):
    from app.config import Settings
    db_pw = tmp_path / "db"
    db_pw.write_text("p@ss/w:rd%\n")
    rd_pw = tmp_path / "rd"
    rd_pw.write_text("r3dis pw")
    for k in ("CLOUDSEC_DATABASE_URL", "CLOUDSEC_BROKER_URL"):
        monkeypatch.delenv(k, raising=False)
    s = Settings(_env_file=None, database_password_file=str(db_pw), broker_password_file=str(rd_pw),
                 database_host="db", broker_host="redis")
    assert s.database_url == "postgresql+psycopg2://cloudsec:p%40ss%2Fw%3Ard%25@db:5432/cloudsec"
    assert s.broker_url == "redis://:r3dis%20pw@redis:6379/0"
    # an explicit URL wins over the password file
    s2 = Settings(_env_file=None, database_url="sqlite:///x.db", database_password_file=str(db_pw))
    assert s2.database_url == "sqlite:///x.db"
    empty = tmp_path / "empty"
    empty.write_text("\n")

    with pytest.raises(ValueError):
        Settings(_env_file=None, database_password_file=str(empty))


def test_production_refuses_the_sqlite_default(monkeypatch):
    from app.config import Settings
    monkeypatch.delenv("CLOUDSEC_DATABASE_URL", raising=False)
    with pytest.raises(ValueError):
        Settings(_env_file=None, env="production")
    assert Settings(_env_file=None, env="development").database_url.startswith("sqlite")
