# Windows Event ID Lookup

Look up common Windows Event IDs by number, category, or text.

**More cybersecurity tools at [Entry To Cyber](https://entrytocyber.com)**

Tool page: https://entrytocyber.com/tools/windows-event-id-lookup/

---

## Features

- Search by Event ID (e.g., 4624)
- Filter by category (Security/System)
- Search by label or description
- JSON output for scripting
- Quick list of common Event IDs

## Installation

```bash
git clone https://github.com/soufnow/windows-event-id-lookup.git
cd windows-event-id-lookup
```

No dependencies - Python 3.6+ only.

## Usage

### Lookup by ID

```bash
python windows_event_id_lookup.py 4624
python windows_event_id_lookup.py -i 7045
```

### Filter by Category

```bash
python windows_event_id_lookup.py -c Security
python windows_event_id_lookup.py System
```

### Search by Text

```bash
python windows_event_id_lookup.py -s logon
python windows_event_id_lookup.py "service install"
```

### List IDs

```bash
python windows_event_id_lookup.py --list
```

### JSON Output

```bash
python windows_event_id_lookup.py 4625 -j
```

## Example Output

```
==============================================================
     WINDOWS EVENT ID LOOKUP
==============================================================
ID     Category  Label              Description
------------------------------------------------
4624   Security  Logon              An account was successfully logged on

More tools: https://entrytocyber.com
==============================================================
```

## Options

| Flag | Description |
|------|-------------|
| `-i, --id` | Exact Event ID |
| `-c, --category` | Category filter |
| `-s, --search` | Search by text |
| `--list` | List all known IDs |
| `-j, --json` | JSON output |
| `-q, --quiet` | Output rows only |

## Author

**Soufiane Taoufik** - [entrytocyber.com](https://entrytocyber.com)

## License

MIT License
