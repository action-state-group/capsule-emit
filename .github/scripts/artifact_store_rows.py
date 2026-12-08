# SPDX-License-Identifier: Apache-2.0
"""Language-neutral SQL access for the artifact store interlock.

Usage (target: an SQLite file, or host:port/database for MySQL and PostgreSQL):
  python artifact_store_rows.py dump     <sqlite|mysql|postgres> <target> <namespace>
  python artifact_store_rows.py created  <sqlite|mysql|postgres> <target> <namespace>
  python artifact_store_rows.py schema   <sqlite|mysql|postgres> <target>
  python artifact_store_rows.py copy     <sqlite|mysql|postgres> <target> <from-namespace> <to-namespace>
  python artifact_store_rows.py tamper   <sqlite|mysql|postgres> <target> <namespace>
  python artifact_store_rows.py createdb <mysql|postgres> <host:port/database>

``dump`` prints every row of one namespace in capsule_store_capsules and
capsule_store_artifacts, ordered by key, with BLOBs in hex, so the rows each
language writes can be compared byte for byte, then the index extension's
declaration, its records in admission order and its entries by Capsule ID. The namespace column prints as
``<namespace>``. Timestamps are wall-clock values, so ``created_at`` and
``purged_at`` print only as NULL, or as whether the value has the contract's
UTC form (SQLite ``%Y-%m-%dT%H:%M:%fZ``; MySQL a DATETIME(6) within the last
hour of UTC_TIMESTAMP; PostgreSQL a TIMESTAMPTZ within the last hour). ``created`` prints each row's exact ``created_at``, to
show a store left existing rows untouched. ``schema`` prints the tables' DDL as
the database reports it. ``copy`` duplicates a namespace's rows, timestamps
included; ``tamper`` changes one stored checksum (the interlock's negative
control); ``createdb`` drops and creates a database.
"""

from __future__ import annotations

import re
import sys

TABLES = ("capsule_store_capsules", "capsule_store_artifacts")  # parents first
# The index extension's tables. They are derived from the records, so copy
# leaves them out (a reader's init_index rebuilds them); schema and dump
# compare them.
INDEX_TABLES = ("capsule_store_index_paths", "capsule_store_index_records", "capsule_store_index")
SQLITE_UTC = "____-__-__T__:__:__.___Z"


def connect(kind: str, target: str, database: bool = True):
    if kind == "sqlite":
        import sqlite3

        return sqlite3.connect(target), "?"
    if kind == "postgres":
        import psycopg

        name = target.partition("/")[2] if database else "postgres"
        address = target.partition("/")[0]
        # createdb runs outside a transaction.
        url = f"postgresql://postgres@{address}/{name}"
        return psycopg.connect(url, autocommit=not database), "%s"
    import pymysql

    address, _, name = target.partition("/")
    host, _, port = address.partition(":")
    options = {"database": name} if database else {}
    return pymysql.connect(host=host, port=int(port), user="root", **options), "%s"


def cell(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "x'" + bytes(value).hex() + "'"
    return repr(str(value))


def utc(kind: str, column: str) -> str:
    if kind == "sqlite":
        return f"CASE WHEN {column} IS NULL THEN NULL ELSE {column} LIKE '{SQLITE_UTC}' END"
    if kind == "postgres":
        return f"CASE WHEN {column} IS NULL THEN NULL ELSE {column} BETWEEN now() - INTERVAL '1 hour' AND now() END"
    return (
        f"CASE WHEN {column} IS NULL THEN NULL ELSE {column} BETWEEN "
        f"UTC_TIMESTAMP(6) - INTERVAL 1 HOUR AND UTC_TIMESTAMP(6) END"
    )


def postgres_schema(cursor, table: str) -> None:
    """PostgreSQL has no SHOW CREATE TABLE: columns, constraints and indexes
    as the catalog reports them."""
    for query in (
        "SELECT column_name,data_type,character_maximum_length,collation_name,is_nullable,column_default,"
        "is_identity,identity_generation FROM information_schema.columns "
        "WHERE table_schema=current_schema() AND table_name=%s ORDER BY ordinal_position",
        "SELECT conname,pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=to_regclass(%s) ORDER BY conname",
        "SELECT indexname,indexdef FROM pg_indexes WHERE schemaname=current_schema() AND tablename=%s "
        "ORDER BY indexname",
    ):
        cursor.execute(query, (table,))
        for row in cursor.fetchall():
            print("schema " + table + "\t" + "\t".join(cell(c) for c in row))


def main(argv: list[str]) -> int:
    action, kind, target, *rest = argv
    if action == "createdb":
        conn, _ = connect(kind, target, database=False)
        name = target.partition("/")[2]
        # The name goes into DDL: only the interlock's own databases.
        if not re.fullmatch(r"capsule_interlock_[a-z0-9_]+", name):
            raise SystemExit(f"createdb: refusing database {name!r}")
        quote = '"' if kind == "postgres" else "`"
        with conn.cursor() as cursor:
            cursor.execute(f"DROP DATABASE IF EXISTS {quote}{name}{quote}")
            cursor.execute(f"CREATE DATABASE {quote}{name}{quote}")
        return 0
    conn, mark = connect(kind, target)
    cursor = conn.cursor()
    if action == "schema":
        for table in TABLES + INDEX_TABLES:
            if kind == "postgres":
                postgres_schema(cursor, table)
                continue
            if kind == "sqlite":
                cursor.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,))
            else:
                cursor.execute(f"SHOW CREATE TABLE {table}")
            for row in cursor.fetchall():
                print(row[-1])
        return 0
    namespace = rest[0]
    if action == "copy":
        destination = rest[1]
        for table in TABLES:
            cursor.execute(f"SELECT * FROM {table} WHERE namespace={mark}", (namespace,))
            columns = [d[0] for d in cursor.description]
            rows = [
                tuple(destination if c == "namespace" else v for c, v in zip(columns, row))
                for row in cursor.fetchall()
            ]
            if rows:
                values = ",".join([mark] * len(columns))
                cursor.executemany(f"INSERT INTO {table} ({','.join(columns)}) VALUES({values})", rows)
        conn.commit()
        return 0
    if action == "tamper":
        cursor.execute(
            f"UPDATE capsule_store_capsules SET record_sha256={mark} WHERE namespace={mark}",
            ("0" * 64, namespace),
        )
        conn.commit()
        return 0
    if action == "created":
        for table, key in (("capsule_store_capsules", "capsule_id"), ("capsule_store_artifacts", "capsule_id,name")):
            cursor.execute(f"SELECT {key},created_at FROM {table} WHERE namespace={mark} ORDER BY {key}", (namespace,))
            for row in cursor.fetchall():
                print(table + "\t" + "\t".join(cell(c) for c in row))
        return 0
    if action != "dump":
        raise SystemExit(__doc__)
    cursor.execute(
        f"SELECT capsule_id,record_class,capsule_bytes,producer_envelope,record_sha256,{utc(kind, 'created_at')} "
        f"FROM capsule_store_capsules WHERE namespace={mark} ORDER BY capsule_id",
        (namespace,),
    )
    for row in cursor.fetchall():
        print("capsule\t<namespace>\t" + "\t".join(cell(c) for c in row))
    cursor.execute(
        "SELECT capsule_id,name,digest_field,content_bytes,content_sha256,retention_state,"
        f"{utc(kind, 'created_at')},{utc(kind, 'purged_at')} "
        f"FROM capsule_store_artifacts WHERE namespace={mark} ORDER BY capsule_id,name",
        (namespace,),
    )
    for row in cursor.fetchall():
        print("artifact\t<namespace>\t" + "\t".join(cell(c) for c in row))
    # Admission numbers come from an auto-increment, so the dump shows their
    # order, not their values, and index rows by the Capsule ID they belong to.
    cursor.execute(f"SELECT paths FROM capsule_store_index_paths WHERE namespace={mark}", (namespace,))
    for row in cursor.fetchall():
        print("index_paths\t<namespace>\t" + cell(row[0]))
    cursor.execute(
        f"SELECT capsule_id,ts FROM capsule_store_index_records WHERE namespace={mark} ORDER BY seq", (namespace,)
    )
    for rank, row in enumerate(cursor.fetchall(), 1):
        print(f"index_record\t<namespace>\t{rank}\t" + "\t".join(cell(c) for c in row))
    cursor.execute(
        "SELECT r.capsule_id,i.path,i.value_sha256 FROM capsule_store_index i "
        "JOIN capsule_store_index_records r ON r.seq=i.seq "
        f"WHERE i.namespace={mark} ORDER BY r.capsule_id,i.path,i.value_sha256",
        (namespace,),
    )
    for row in cursor.fetchall():
        print("index_entry\t<namespace>\t" + "\t".join(cell(c) for c in row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
