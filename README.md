# vaccine

A command-line tool that detects **SQL injection** vulnerabilities in a given URL by
sending a crafted requests and analysing the responses. When a parameter is
confirmed vulnerable it reports the vulnerable parameter, the payload used and the detected
database engine, and (for MySQL) extracts the database name, tables, columns and a full
data dump, all saved to a JSON storage file.

## Requirements

- Python 3 (tested on 3.12)
- The [`requests`](https://pypi.org/project/requests/) library

```bash
pip install -r requirements.txt
```

## Usage

```
./vaccine.py [-o FILE] [-X METHOD] URL
```

Equivalently: `python3 vaccine.py [-o FILE] [-X METHOD] URL`

| Option | Meaning | Default |
|--------|---------|---------|
| `URL`  | Target URL. Parameters to test are taken from its query string (e.g. `...?id=1`). | — |
| `-X`   | HTTP method: `GET` or `POST`. | `GET` |
| `-o`   | Storage file for results (JSON). Created on first run if missing. | `data.json` |

For **POST**, the parameters are still written in the URL's query string; the tool moves
them into the request body automatically. Example:
`./vaccine.py -X POST "http://host/login?uname=admin&passwd=x&submit=Submit"`.

## How it works

For every parameter in the URL the tool runs tests:

1. **Error-based detection** — injects a single quote `'` and scans the response for known
   database error messages. A match confirms the injection **and identifies the engine**.
2. **Boolean-based (blind) detection** — sends a always-true (`' AND '1'='1`) and an
   always-false (`' AND '1'='2`) condition and compares the two responses. A difference in
   the response means the database is evaluating our logic — injection confirmed even when
   no error is shown.

### Database engines

Engines are identified from their distinctive error signatures (see `db_signature` in
`vaccine.py`). The tool recognises **four**: **MySQL**, **SQLite**, **Oracle** and
**Microsoft SQL Server**. (Automated data extraction is implemented for MySQL via
`information_schema`.)

### Data extraction (MySQL)

When a MySQL target is confirmed vulnerable, the tool uses **UNION-based** injection to:
determine the number of columns (`ORDER BY`), find a reflected column, then read
`version()`, `database()`, the table names, each table's columns, and finally dump every
row. Results go to the storage file.

## Storage file

A JSON array; each run appends one record:

```json
{
  "url": "...",
  "method": "GET",
  "vulnerable_parameter": "id",
  "engine": "MySQL",
  "findings": [ { "param": "id", "method": "error-based", "engine": "MySQL", ... } ],
  "data": {
    "dbms": "MySQL", "version": "...", "database": "security",
    "tables": { "users": { "columns": ["id","username","password"], "rows": ["1|admin|admin", ...] } }
  }
}
```

## Local practice lab

A deliberately vulnerable, MySQL-backed target (sqli-labs) is provided via Docker. See
[`lab/docker-compose.yml`]

```bash
docker compose -f lab/docker-compose.yml up -d
# first run only: open http://127.0.0.1:8080/sql-connections/setup-db.php once
```

## Examples

GET injection against the lab:

```
python3 vaccine.py "http://127.0.0.1:8080/Less-1/?id=1"
```

POST injection against the lab:

```
python3 vaccine.py -X POST "http://127.0.0.1:8080/Less-11/?uname=admin&passwd=x&submit=Submit"
```

A non-vulnerable parameter reports nothing:

```
python3 vaccine.py "http://demo.testfire.net/search.jsp?query=book"
```

Test db detection for MSSQL
```
python3 vaccine.py "http://testaspnet.vulnweb.com/ReadNews.aspx?id=1"
```

Test db detection for SQLite
```
python3 vaccine.py -o /tmp/sqlite.json "http://127.0.0.1:8081/rest/products/search?q=apple"
```
