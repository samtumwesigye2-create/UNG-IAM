from ecosystem_permissions import PERMISSIONS


def test_atlas_read_and_write_permissions_are_distinct():
    assert "atlas.registry.read" in PERMISSIONS
    assert "atlas.registry.write" in PERMISSIONS
    assert "atlas.control.read" in PERMISSIONS
    assert "atlas.control.write" in PERMISSIONS


def test_atlas_service_identity_permissions_are_seeded():
    source = open("ecosystem_permissions.py", encoding="utf-8").read()
    assert "role_name='atlas-service'" in source
    assert "svc-ung-atlas" in source
    assert "UNG_ATLAS_SERVICE_TOKEN" in source
