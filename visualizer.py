"""
Visualization module for Dynamic Blackspot Collector.

Generates interactive Folium heatmaps from closed incident data
to identify dangerous road sections with frequent breakdowns.
"""

import argparse
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

import pandas as pd

try:
    import folium
    from folium.plugins import HeatMap, MarkerCluster
    FOLIUM_AVAILABLE = True
except ImportError:
    FOLIUM_AVAILABLE = False

from config import config
from db_manager import db_manager
from models import IncidentStatus

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class BlackspotVisualizer:
    """
    Generates heatmaps and visualizations from incident data.
    """
    
    def __init__(
        self,
        min_duration_minutes: int = 15,
        output_path: Optional[Path] = None,
    ):
        """
        Initialize visualizer.
        
        Args:
            min_duration_minutes: Filter out incidents shorter than this
            output_path: Path for HTML output
        """
        self.min_duration = min_duration_minutes
        self.output_path = output_path or config.visualization.output_file
    
    def load_incidents_dataframe(self) -> pd.DataFrame:
        """
        Load closed incidents from database into Pandas DataFrame.
        
        Returns:
            DataFrame with incident data
        """
        with db_manager.get_session() as session:
            incidents = db_manager.get_closed_incidents(
                session=session,
                min_duration_minutes=self.min_duration,
            )
            
            if not incidents:
                logger.warning("No closed incidents found matching criteria")
                return pd.DataFrame()
            
            # Convert to list of dicts
            data = []
            for inc in incidents:
                data.append({
                    "incident_id": inc.incident_id,
                    "beacon_uuid": inc.beacon_uuid,
                    "latitude": inc.latitude,
                    "longitude": inc.longitude,
                    "start_time": inc.start_time,
                    "end_time": inc.end_time,
                    "duration_minutes": inc.duration_minutes,
                })
            
            df = pd.DataFrame(data)
            logger.info(f"Loaded {len(df)} incidents (min duration: {self.min_duration} min)")
            return df
    
    def generate_heatmap(self, df: Optional[pd.DataFrame] = None) -> folium.Map:
        """
        Generate a Folium heatmap from incident data.
        
        Args:
            df: Optional pre-loaded DataFrame
            
        Returns:
            Folium Map object
        """
        if not FOLIUM_AVAILABLE:
            raise ImportError("Folium is required. Install with: pip install folium")
        
        if df is None:
            df = self.load_incidents_dataframe()
        
        # Create base map centered on Spain
        m = folium.Map(
            location=[config.visualization.center_latitude, config.visualization.center_longitude],
            zoom_start=config.visualization.default_zoom,
            tiles="cartodbdark_matter",  # Dark theme for better visibility
        )
        
        if df.empty:
            # Add info marker if no data
            folium.Marker(
                [config.visualization.center_latitude, config.visualization.center_longitude],
                popup="No incident data available",
                icon=folium.Icon(color="gray", icon="info-sign"),
            ).add_to(m)
            return m
        
        # Prepare heatmap data: [lat, lon, weight]
        # Weight by duration (longer = more intense)
        heat_data = []
        for _, row in df.iterrows():
            # Normalize weight (cap at 120 min for visualization)
            weight = min(row["duration_minutes"], 120) / 120
            heat_data.append([row["latitude"], row["longitude"], weight])
        
        # Add heatmap layer
        HeatMap(
            heat_data,
            name="Breakdown Heatmap",
            min_opacity=0.3,
            max_zoom=13,
            radius=25,
            blur=15,
            gradient={
                0.2: "blue",
                0.4: "lime",
                0.6: "yellow",
                0.8: "orange",
                1.0: "red",
            },
        ).add_to(m)
        
        # Add marker cluster for individual incidents
        marker_cluster = MarkerCluster(name="Individual Incidents").add_to(m)
        
        for _, row in df.iterrows():
            popup_html = f"""
            <b>Incident</b><br>
            Duration: {row['duration_minutes']} min<br>
            Start: {row['start_time'].strftime('%Y-%m-%d %H:%M')}<br>
            End: {row['end_time'].strftime('%Y-%m-%d %H:%M') if row['end_time'] else 'N/A'}<br>
            Coords: {row['latitude']:.5f}, {row['longitude']:.5f}
            """
            
            # Color by duration
            if row["duration_minutes"] >= 60:
                color = "red"
            elif row["duration_minutes"] >= 30:
                color = "orange"
            else:
                color = "green"
            
            folium.CircleMarker(
                location=[row["latitude"], row["longitude"]],
                radius=5,
                popup=folium.Popup(popup_html, max_width=300),
                color=color,
                fill=True,
                fillOpacity=0.7,
            ).add_to(marker_cluster)
        
        # Add layer control
        folium.LayerControl().add_to(m)
        
        # Add title
        title_html = f"""
        <div style="position: fixed; 
                    top: 10px; left: 50px; 
                    background-color: rgba(0,0,0,0.8); 
                    padding: 10px 20px; 
                    border-radius: 5px;
                    z-index: 9999;">
            <h4 style="margin: 0; color: white;">
                🚗 V16 Breakdown Blackspots
            </h4>
            <p style="margin: 5px 0 0 0; color: #ccc; font-size: 12px;">
                {len(df)} incidents (≥{self.min_duration} min) | 
                Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}
            </p>
        </div>
        """
        m.get_root().html.add_child(folium.Element(title_html))
        
        return m
    
    def save_heatmap(self, m: Optional[folium.Map] = None) -> Path:
        """
        Generate and save heatmap to HTML file.
        
        Returns:
            Path to saved file
        """
        if m is None:
            m = self.generate_heatmap()
        
        output = Path(self.output_path)
        m.save(str(output))
        
        logger.info(f"Heatmap saved to: {output.absolute()}")
        return output
    
    def generate_statistics_report(self, df: Optional[pd.DataFrame] = None) -> dict:
        """
        Generate statistical summary of incidents.
        
        Returns:
            Dictionary with statistics
        """
        if df is None:
            df = self.load_incidents_dataframe()
        
        if df.empty:
            return {"error": "No data available"}
        
        return {
            "total_incidents": len(df),
            "total_duration_hours": round(df["duration_minutes"].sum() / 60, 1),
            "avg_duration_minutes": round(df["duration_minutes"].mean(), 1),
            "max_duration_minutes": int(df["duration_minutes"].max()),
            "min_duration_minutes": int(df["duration_minutes"].min()),
            "unique_beacons": df["beacon_uuid"].nunique(),
            "date_range": {
                "start": df["start_time"].min().isoformat() if not df.empty else None,
                "end": df["end_time"].max().isoformat() if not df.empty else None,
            },
            "top_locations": df.groupby(
                [df["latitude"].round(2), df["longitude"].round(2)]
            ).size().nlargest(5).to_dict(),
        }


# =============================================================================
# CLI Entry Point
# =============================================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate V16 Breakdown Heatmap from collected data"
    )
    
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=str(config.visualization.output_file),
        help=f"Output HTML file path (default: {config.visualization.output_file})",
    )
    
    parser.add_argument(
        "--min-duration", "-d",
        type=int,
        default=config.visualization.min_duration_minutes,
        help=f"Minimum incident duration in minutes (default: {config.visualization.min_duration_minutes})",
    )
    
    parser.add_argument(
        "--stats", "-s",
        action="store_true",
        help="Print statistics report",
    )
    
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    
    # Initialize database
    db_manager.init_database()
    
    visualizer = BlackspotVisualizer(
        min_duration_minutes=args.min_duration,
        output_path=Path(args.output),
    )
    
    # Load data
    df = visualizer.load_incidents_dataframe()
    
    # Print stats if requested
    if args.stats:
        stats = visualizer.generate_statistics_report(df)
        print("\n📊 Incident Statistics:")
        for key, value in stats.items():
            print(f"  {key}: {value}")
        print()
    
    # Generate heatmap
    if not FOLIUM_AVAILABLE:
        print("❌ Folium not installed. Run: pip install folium")
        return
    
    if df.empty:
        print("⚠️ No incident data found. Run the ingestor first.")
        return
    
    heatmap = visualizer.generate_heatmap(df)
    output_path = visualizer.save_heatmap(heatmap)
    
    print(f"✅ Heatmap generated: {output_path}")
    print(f"   Open in browser to view the breakdown blackspots")


if __name__ == "__main__":
    main()
