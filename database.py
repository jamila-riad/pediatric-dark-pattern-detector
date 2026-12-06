"""Optional Atlas storage. Only explicitly approved research scans are published."""
import datetime
import hashlib
import re
import uuid

SCANNER_VERSION = '1.0-xml'

def connect(uri):
    from pymongo import MongoClient
    client = MongoClient(uri, serverSelectionTimeoutMS=5000, connectTimeoutMS=5000, socketTimeoutMS=10000)
    client.admin.command('ping')
    return client['dark_pattern_audit']

def save_result(db, result, package, version, title):
    package = package.strip().lower()
    version, title = version.strip(), title.strip()
    if not re.fullmatch(r'[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+', package) or not version or not title:
        raise ValueError('Provide a valid package ID, version and app name.')
    if not result['stats'].get('files'):
        raise ValueError('No scan-ready XML.')
    now = datetime.datetime.now(datetime.timezone.utc)
    scan_id = uuid.uuid4().hex
    # Store findings separately; publish only after all writes succeed.
    db.applications.update_one({'_id': package}, {'$set': {'name': title, 'package': package}}, upsert=True)
    db.scans.insert_one({'_id': scan_id, 'package': package, 'version': version, 'name': title, 'scanned_at': now, 'scanner_version': SCANNER_VERSION, 'rating': result['rating'], 'category': result['category'], 'category_evidence': result.get('category_evidence',''), 'stats': result['stats'], 'finding_count': len(result['findings']), 'published': False})
    try:
        for i, f in enumerate(result['findings']):
            # Keep only derived evidence; do not persist raw XML or preview trees.
            item = {k:f[k] for k in ('code','name','severity','details','location','screen','tag','eid','extra','sdk_component_hint') if k in f}
            item['extra'] = dict(item.get('extra', {}))
            if 'snippet' in item['extra']: item['extra']['snippet'] = item['extra']['snippet'][:300]
            db.findings.insert_one({'_id': f'{scan_id}:{i}', 'scan_id': scan_id, **item})
        db.scans.update_one({'_id': scan_id}, {'$set': {'published': True}})
    except Exception:
        # Incomplete records remain invisible to search.
        raise
    return scan_id

def search(db, query):
    q = re.escape(query.strip()[:100])
    if not q: return []
    return list(db.scans.find({'published': True, '$or': [{'name': {'$regex': q, '$options':'i'}}, {'package': {'$regex': q, '$options':'i'}}]}).sort('scanned_at', -1).limit(100))

def load_result(db, scan):
    findings = list(db.findings.find({'scan_id': scan['_id']}))
    if len(findings) != scan['finding_count']: raise ValueError('Incomplete saved assessment.')
    return {'app': scan['name'], 'category': scan['category'], 'category_evidence': scan.get('category_evidence',''), 'rating': scan['rating'], 'stats': scan['stats'], 'findings': findings}
