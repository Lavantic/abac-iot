import pytest
import sys
import os

# Add the pdp directory to the Python path so we can import app
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../pdp')))
from app import app, SECURITY_LABELS

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_index_route(client):
    response = client.get('/')
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "running"

def test_admin_override_authorization(client):
    # Admin should be permitted regardless of strict resource label matching
    payload = {
        "user_id": "u001",  # Admin user
        "device_id": "d001",  # High security resource
        "operation": "Configure"
    }
    response = client.post('/authorize', json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["decision"] == "Permit"
    assert "Admin role overrides" in data["reason"]

def test_guest_read_permission(client):
    # Guest with sufficient clearance should be permitted for Read operations
    payload = {
        "user_id": "u003",  # Guest user
        "device_id": "d002",  # Medium security resource
        "operation": "Read"
    }
    response = client.post('/authorize', json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["decision"] == "Permit"

def test_guest_write_denial(client):
    # Guest should be denied for non-Read operations (like Write)
    payload = {
        "user_id": "u003",  # Guest user
        "device_id": "d002",
        "operation": "Write"
    }
    response = client.post('/authorize', json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["decision"] == "Deny"

def test_insufficient_clearance(client):
    # Low clearance user attempting to access a High security device
    payload = {
        "user_id": "u003",  # Guest/Low clearance
        "device_id": "d001",  # High security device
        "operation": "Read"
    }
    response = client.post('/authorize', json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["decision"] == "Deny"
    assert "Insufficient clearance level" in data["reason"]

def test_malformed_request(client):
    # Missing required fields should fail closed with Deny
    payload = {
        "user_id": "u001",
        "operation": "Read"
        # missing device_id
    }
    response = client.post('/authorize', json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["decision"] == "Deny"