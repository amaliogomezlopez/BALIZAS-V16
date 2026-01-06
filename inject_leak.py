from db import db_manager
from datetime import datetime
import uuid

def inject():
    session = db_manager.get_session()
    
    # Barrio de Salamanca (Residential)
    # Lat: 40.4292, Lon: -3.6766
    lat, lon = 40.4292, -3.6766
    
    b, _ = db_manager.upsert_beacon(
        session,
        beacon_uuid=f"TEST-LEAK-{str(uuid.uuid4())[:8]}",
        latitude=lat,
        longitude=lon,
        reported_time=datetime.utcnow()
    )
    
    session.commit()
    print(f"✅ Injected Residential Beacon: {b.beacon_uuid} at {lat}, {lon}")
    session.close()

if __name__ == "__main__":
    db_manager.init_database()
    inject()
