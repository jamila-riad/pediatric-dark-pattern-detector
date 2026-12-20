"""Optional Atlas storage. Only explicitly approved research scans are published."""
import datetime
import hashlib
import json
import re
import uuid

SCANNER_VERSION = '1.0-xml'

def connect(uri):
    from pymongo import MongoClient
    client = MongoClient(uri, serverSelectionTimeoutMS=5000, connectTimeoutMS=5000, socketTimeoutMS=10000)
    client.admin.command('ping')
    return client['dark_pattern_audit']

PREVIEW_ATTRIBUTES = {
    "id", "text", "hint", "contentDescription", "title", "label", "summary",
    "tooltipText", "description", "prompt", "checked", "visibility", "orientation",
    "background", "textColor", "textSize", "layout_width", "layout_height",
    "layout_gravity", "layout_marginEnd", "layout_marginRight", "layout_marginTop",
    "layout_marginStart", "layout_alignParentEnd", "layout_alignEnd",
}


def preview_record(node, depth=0):
    """Keep a compact derived component preview for the saved assessment."""
    return {
        "tag": node["tag"][:80],
        "a": {k: v[:140] for k, v in node["a"].items() if k in PREVIEW_ATTRIBUTES},
        "target": bool(node["target"]),
        "component_only": bool(node.get("component_only")),
        "children": [preview_record(child, depth + 1) for child in node["children"]] if depth < 2 else [],
    }


def save_result(db, result, package, version, title, *, sha256=None, request=False):
    package = package.strip().lower()
    version, title = version.strip(), title.strip()
    if not re.fullmatch(r'[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+', package) or not version or not title or len(title) > 300 or len(version) > 100:
        raise ValueError('Provide a valid package ID, version and app name.')
    if not result['stats'].get('files'):
        raise ValueError('No scan-ready XML.')
    now = datetime.datetime.now(datetime.timezone.utc)
    scan_id = uuid.uuid4().hex
    if sha256 is not None or request:
        if sha256 is not None and not re.fullmatch(r'[0-9a-f]{64}', sha256):
            raise ValueError('Invalid APK SHA-256.')
        # Stable across retries of the same assessment, including after a partial write.
        payload = [package, version, title, sha256, SCANNER_VERSION, result['rating'],
                   result['category'], result.get('category_evidence', ''), result['stats'],
                   [{k: v for k, v in item.items() if k != 'preview'} for item in result['findings']]]
        prefix = b'parent-request:' if request else b''
        scan_id = hashlib.sha256(prefix + json.dumps(payload, sort_keys=True).encode()).hexdigest()
    # Store findings separately; publish only after all writes succeed.
    if not request:
        db.applications.update_one({'_id': package}, {'$set': {'name': title, 'package': package}}, upsert=True)
    scan = {'_id': scan_id, 'package': package, 'version': version, 'name': title, 'scanned_at': now, 'scanner_version': SCANNER_VERSION, 'rating': result['rating'], 'category': result['category'], 'category_evidence': result.get('category_evidence',''), 'stats': result['stats'], 'finding_count': len(result['findings']), 'published': False}
    if sha256 is not None:
        scan['sha256'] = sha256
    db.scans.update_one({'_id': scan_id}, {'$setOnInsert': scan}, upsert=True)
    try:
        for i, f in enumerate(result['findings']):
            # Store derived evidence and a compact component preview.
            item = {k:f[k] for k in ('code','name','severity','details','location','screen','tag','eid','extra','sdk_component_hint') if k in f}
            item['extra'] = dict(item.get('extra', {}))
            if 'snippet' in item['extra']: item['extra']['snippet'] = item['extra']['snippet'][:300]
            finding_id = f'{scan_id}:{i}'
            update = {'$setOnInsert': {'scan_id': scan_id, **item}}
            if f.get('preview'):
                update['$set'] = {'preview': preview_record(f['preview'])}
            db.findings.update_one({'_id': finding_id}, update, upsert=True)
        if request:
            db.scans.update_one({'_id': scan_id, 'published': False}, {'$set': {'parent_request_pending': True}})
        else:
            db.scans.update_one({'_id': scan_id}, {'$set': {'published': True}})
    except Exception:
        # Incomplete records remain invisible to search.
        raise
    return scan_id

def pending_requests(db):
    return list(db.scans.find({'published': False, 'parent_request_pending': True})
                .sort('scanned_at', -1).limit(100))


def approve_request(db, scan_id):
    query = {'_id': scan_id, 'published': False, 'parent_request_pending': True}
    scan = db.scans.find_one(query)
    if scan is None:
        return False
    load_result(db, scan)
    db.applications.update_one({'_id': scan['package']},
                               {'$set': {'name': scan['name'], 'package': scan['package']}}, upsert=True)
    update = {'$set': {'published': True, 'parent_request_pending': False}}
    return bool(db.scans.update_one(query, update).modified_count)


def search(db, query):
    q = re.escape(query.strip()[:100])
    if not q: return []
    return list(db.scans.find({'published': True, '$or': [{'name': {'$regex': q, '$options':'i'}}, {'package': {'$regex': q, '$options':'i'}}]}).sort('scanned_at', -1).limit(100))

def load_result(db, scan):
    findings = list(db.findings.find({'scan_id': scan['_id']}))
    if len(findings) != scan['finding_count']: raise ValueError('Incomplete saved assessment.')
    return {'app': scan['name'], 'category': scan['category'], 'category_evidence': scan.get('category_evidence',''), 'rating': scan['rating'], 'stats': scan['stats'], 'findings': findings}


def submit_observation(db, scan_id, comment, rating=None):
    comment = comment.strip()
    if len(comment) > 1000 or (rating is not None and (type(rating) is not int or not 1 <= rating <= 5)):
        raise ValueError("Enter a comment of up to 1,000 characters or a rating from 1 to 5.")
    if not comment and rating is None:
        raise ValueError("Enter a comment or choose a rating.")
    scan = db.scans.find_one({'_id': scan_id})
    if not scan or not (scan.get('published') or scan.get('parent_request_pending')):
        raise ValueError("This assessment is unavailable.")
    fields = {key: scan[key] for key in ('package', 'version', 'name')}
    identity = [scan['package'], scan['version'], comment, rating]
    observation_id = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    db.parent_observations.update_one({'_id': observation_id}, {'$setOnInsert': {
        **fields, 'comment': comment, 'rating': rating, 'status': 'pending',
        'submitted_at': datetime.datetime.now(datetime.timezone.utc),
    }}, upsert=True)


def list_observations(db, scan=None):
    query = {'status': 'pending'} if scan is None else {
        'status': 'approved', 'package': scan['package'], 'version': scan['version'],
    }
    return list(db.parent_observations.find(query).sort('submitted_at', -1).limit(50))


def moderate_observation(db, observation_id, approved):
    query = {'_id': observation_id, 'status': 'pending'}
    observation = db.parent_observations.find_one(query)
    if observation is None:
        return False
    if approved and not db.scans.find_one({
        'package': observation['package'], 'version': observation['version'], 'published': True,
    }):
        raise ValueError("Publish an assessment for this app version before approving its observation.")
    update = {'$set': {'status': 'approved' if approved else 'rejected'}}
    return bool(db.parent_observations.update_one(query, update).modified_count)
