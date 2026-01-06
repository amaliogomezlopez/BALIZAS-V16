"""
Seed Test Data - V16 Pipeline Verification.

Injects synthetic beacon data into SQLite to test the Analysis and Visualization modules
without waiting for real API data.
"""

from db import db_manager
from datetime import datetime
import uuid

def seed():
    print("🌱 Seeding database with mock data...")
    session = db_manager.get_session()
    
    # 1. Highway (A-6) - Should be Low Risk
    # Lat: 40.4893, Lon: -3.8679
    b1, _ = db_manager.upsert_beacon(
        session,
        beacon_uuid=f"TEST-HWY-{str(uuid.uuid4())[:8]}",
        latitude=40.4893,
        longitude=-3.8679,
        reported_time=datetime.utcnow()
    )
    
    # 2. Residential (Puerta del Sol) - Should be Privacy Leak (High Risk)
    # Lat: 40.4168, Lon: -3.7038
    b2, _ = db_manager.upsert_beacon(
        session,
        beacon_uuid=f"TEST-RES-{str(uuid.uuid4())[:8]}",
        latitude=40.4168,
        longitude=-3.7038,
        reported_time=datetime.utcnow()
    )
    
    # 3. Rural/Remote - Should be Low/Medium Risk
    # Lat: 39.8628, Lon: -4.0273
    b3, _ = db_manager.upsert_beacon(
        session,
        beacon_uuid=f"TEST-RUR-{str(uuid.uuid4())[:8]}",
        latitude=39.8628,
        longitude=-4.0273,
        reported_time=datetime.utcnow()
    )
    
    session.commit()
    print(f"✅ Injected 3 records:\n  1. {b1.beacon_uuid} (Highway)\n  2. {b2.beacon_uuid} (Residential)\n  3. {b3.beacon_uuid} (Rural)")
    session.close()

if __name__ == "__main__":
    db_manager.init_database()
    seed()
