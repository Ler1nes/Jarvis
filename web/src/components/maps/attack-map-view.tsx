'use client';

import { MapContainer, TileLayer, CircleMarker, Popup } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';

const attacks = [
  { id: 1, lat: 55.7558, lng: 37.6173, severity: 'high', count: 15 },
  { id: 2, lat: 40.7128, lng: -74.006, severity: 'medium', count: 8 },
  { id: 3, lat: 51.5074, lng: -0.1278, severity: 'critical', count: 23 },
];

export default function AttackMapView() {
  return (
    <MapContainer
      center={[51.505, -0.09]}
      zoom={2}
      style={{ height: '100%', width: '100%' }}
    >
      <TileLayer
        url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
        attribution="&copy; OpenStreetMap contributors"
      />
      {attacks.map((attack) => (
        <CircleMarker
          key={attack.id}
          center={[attack.lat, attack.lng]}
          radius={Math.sqrt(attack.count) * 3}
          pathOptions={{
            fillColor:
              attack.severity === 'critical'
                ? '#ef4444'
                : attack.severity === 'high'
                  ? '#f59e0b'
                  : '#10b981',
            color: '#fff',
            weight: 2,
            opacity: 1,
            fillOpacity: 0.7,
          }}
        >
          <Popup>
            Атак: {attack.count}
            <br />
            Серьезность: {attack.severity}
          </Popup>
        </CircleMarker>
      ))}
    </MapContainer>
  );
}
