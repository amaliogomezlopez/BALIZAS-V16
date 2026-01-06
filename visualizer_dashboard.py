"""
Visualizer Dashboard - V16 Investigation Evidence Board

Generates an interactive HTML map to visualize road safety hotspots and privacy leaks.

Features:
1. Heatmap Layer: Visualizes high-density areas of beacon activations (Road Safety).
2. Privacy Layer: Pins specific beacons found in residential/private areas (Privacy Leaks).
3. Statistical Summary: Console output of key metrics.
4. Verification Export: Generates direct Google Maps links for manual auditing.

Usage:
    python visualizer_dashboard.py
"""

import os
import pandas as pd
import folium
from folium import plugins
from sqlalchemy import create_engine, text
from datetime import datetime
from collections import Counter

# Configuration
DB_URL = "sqlite:///./v16_pipeline.db"
OUTPUT_MAP = "investigation_map.html"
VERIFY_FILE = "verify_me.txt"
CENTER_COORDS = [40.4637, -3.7492]  # approximate center of Spain
ZOOM_START = 6

def load_data():
    """Load data from SQLite into Pandas DataFrames"""
    print("⏳ Loading data from database...")
    engine = create_engine(DB_URL)
    
    # query normalized beacons for heatmap
    # We use reported_time if available, else ingested_time for stats
    q_beacons = """
    SELECT latitude, longitude, reported_time, ingested_time 
    FROM beacons_normalized 
    WHERE is_active = 1
    """
    
    # Query privacy leaks for markers
    q_leaks = """
    SELECT beacon_uuid, latitude, longitude, address, address_type, risk_level, last_seen 
    FROM privacy_leaks 
    WHERE risk_level IN ('high', 'critical')
    """
    
    try:
        with engine.connect() as conn:
            df_beacons = pd.read_sql(q_beacons, conn)
            df_leaks = pd.read_sql(q_leaks, conn)
            
        print(f"✅ Loaded {len(df_beacons)} active beacons")
        print(f"✅ Loaded {len(df_leaks)} privacy leaks")
        return df_beacons, df_leaks
        
    except Exception as e:
        print(f"❌ Error loading data: {e}")
        return pd.DataFrame(), pd.DataFrame()

def generate_stats(df_beacons, df_leaks):
    """Calculate and print statistics"""
    total_beacons = len(df_beacons)
    total_leaks = len(df_leaks)
    
    # dangerous hour calculation
    if not df_beacons.empty:
        # User reported_time if possible, fallback to ingested
        times = df_beacons['reported_time'].combine_first(df_beacons['ingested_time'])
        times = pd.to_datetime(times)
        dangerous_hour = times.dt.hour.mode()[0]
        hour_str = f"{dangerous_hour:02d}:00 - {dangerous_hour+1:02d}:00"
    else:
        hour_str = "N/A"

    print("\n" + "="*40)
    print("📊 INVESTIGATION SUMMARY")
    print("="*40)
    print(f"📍 Total Beacons Tracked:   {total_beacons}")
    print(f"🏠 Potential Privacy Leaks: {total_leaks}")
    print(f"⚠️ Most Dangerous Hour:     {hour_str}")
    print("="*40 + "\n")

def create_map(df_beacons, df_leaks):
    """Generate Folium map with Heatmap and Markers"""
    print("🗺️  Generating Evidence Board map...")
    
    m = folium.Map(location=CENTER_COORDS, zoom_start=ZOOM_START, tiles='CartoDB dark_matter')
    
    # --- Layer 1: Heatmap (Road Safety) ---
    if not df_beacons.empty:
        heat_data = df_beacons[['latitude', 'longitude']].values.tolist()
        plugins.HeatMap(
            heat_data,
            name='Road Safety Heatmap',
            radius=15,
            blur=10,
            min_opacity=0.4,
            gradient={0.4: 'blue', 0.65: 'lime', 1: 'red'}
        ).add_to(m)

    # --- Layer 2: Privacy Leaks (Red Markers) ---
    # Group layers for control
    privacy_layer = folium.FeatureGroup(name='Privacy Leaks (Residential)')
    
    for _, row in df_leaks.iterrows():
        # Shorten UUID
        short_id = row['beacon_uuid'][:8]
        address_type = row['address_type'] or "Unknown"
        timestamp = row['last_seen']
        
        popup_html = f"""
        <b>Beacon ID:</b> {short_id}...<br>
        <b>Address Type:</b> {address_type.upper()}<br>
        <b>Detected:</b> {timestamp}<br>
        <b>Risk:</b> {row['risk_level'].upper()}
        """
        
        folium.CircleMarker(
            location=[row['latitude'], row['longitude']],
            radius=6,
            color='red',
            fill=True,
            fill_color='red',
            fill_opacity=0.7,
            popup=folium.Popup(popup_html, max_width=300),
            tooltip=f"Leak: {address_type}"
        ).add_to(privacy_layer)
        
    privacy_layer.add_to(m)
    
    # Add layer control to toggle
    folium.LayerControl().add_to(m)
    
    m.save(OUTPUT_MAP)
    print(f"✅ Map saved to: {os.path.abspath(OUTPUT_MAP)}")

def export_verification_list(df_leaks):
    """Export top 10 leaks to text file for manual verification"""
    print("📝 Exporting verification list...")
    
    # Prioritize 'critical' then 'high'
    # Sort to show most interesting ones first (e.g. by detection count if we had it, or just risk)
    # Since we loaded risk_level, let's sort by that (descending sort not perfect for strings but works for distinct types)
    
    # Actually, let's just take the first 10 for now as we don't have detection counts in this DF explicitly
    # (Though the SQL schema has it, I didn't put it in the SELECT. Let me be safe and just take top 10)
    
    top_10 = df_leaks.head(10)
    
    with open(VERIFY_FILE, 'w', encoding='utf-8') as f:
        f.write("V16 API INVESTIGATION - SUSPICIOUS COORDINATES\n")
        f.write("==============================================\n\n")
        
        for i, row in top_10.iterrows():
            lat, lon = row['latitude'], row['longitude']
            url = f"https://www.google.com/maps/search/?api=1&query={lat},{lon}"
            desc = f"{row['address_type']} ({row['risk_level']})"
            f.write(f"{i+1}. {desc}\n   {url}\n\n")
            
    print(f"✅ Exported top {len(top_10)} locations to: {os.path.abspath(VERIFY_FILE)}")

def main():
    df_beacons, df_leaks = load_data()
    
    if df_beacons.empty and df_leaks.empty:
        print("⚠️ No data found. Ensure ingestor is running.")
        return

    generate_stats(df_beacons, df_leaks)
    create_map(df_beacons, df_leaks)
    
    if not df_leaks.empty:
        export_verification_list(df_leaks)

if __name__ == "__main__":
    main()
