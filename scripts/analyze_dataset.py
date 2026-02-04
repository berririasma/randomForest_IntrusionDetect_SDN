#!/usr/bin/env python3
"""
Analyse du dataset de trafic reseau
Genere des statistiques et visualisations basiques
"""
import csv
import sys
import os
from collections import defaultdict


def load_dataset(filepath):
    """Charger le dataset CSV"""
    records = []
    with open(filepath, 'r', newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Convertir les types
            for key in ['packet_count', 'byte_count', 'src_port', 'dst_port']:
                if key in row and row[key]:
                    try:
                        row[key] = int(row[key])
                    except ValueError:
                        row[key] = 0
            
            for key in ['duration', 'packets_per_second', 'bytes_per_second']:
                if key in row and row[key]:
                    try:
                        row[key] = float(row[key])
                    except ValueError:
                        row[key] = 0.0
            
            records.append(row)
    return records


def analyze_dataset(records):
    """Analyser le dataset et afficher les statistiques"""
    if not records:
        print("Dataset vide")
        return
    
    print("=" * 60)
    print("ANALYSE DU DATASET RESEAU")
    print("=" * 60)
    print()
    
    # Statistiques generales
    print("STATISTIQUES GENERALES")
    print("-" * 40)
    print(f"Nombre d'enregistrements : {len(records)}")
    
    # Comptage par label
    labels = defaultdict(int)
    for r in records:
        labels[r.get('label', 'unknown')] += 1
    
    print(f"Repartition par label :")
    for label, count in sorted(labels.items()):
        pct = count / len(records) * 100
        print(f"   {label}: {count} ({pct:.1f}%)")
    print()
    
    # Statistiques par protocole
    print("REPARTITION PAR PROTOCOLE")
    print("-" * 40)
    protocols = defaultdict(int)
    for r in records:
        protocols[r.get('protocol', 'unknown')] += 1
    
    for proto, count in sorted(protocols.items(), key=lambda x: -x[1]):
        pct = count / len(records) * 100
        print(f"   {proto}: {count} ({pct:.1f}%)")
    print()
    
    # Statistiques de trafic
    print("STATISTIQUES DE TRAFIC")
    print("-" * 40)
    
    total_packets = sum(r.get('packet_count', 0) for r in records)
    total_bytes = sum(r.get('byte_count', 0) for r in records)
    
    pps_values = [r.get('packets_per_second', 0) for r in records if r.get('packets_per_second', 0) > 0]
    bps_values = [r.get('bytes_per_second', 0) for r in records if r.get('bytes_per_second', 0) > 0]
    
    print(f"Total paquets : {total_packets:,}")
    print(f"Total octets  : {total_bytes:,} ({total_bytes / 1024 / 1024:.2f} MB)")
    
    if pps_values:
        print(f"Packets/sec   : min={min(pps_values):.2f}, max={max(pps_values):.2f}, moy={sum(pps_values)/len(pps_values):.2f}")
    if bps_values:
        print(f"Bytes/sec     : min={min(bps_values):.2f}, max={max(bps_values):.2f}, moy={sum(bps_values)/len(bps_values):.2f}")
    print()
    
    # Top IPs source
    print("TOP 5 IPs SOURCE")
    print("-" * 40)
    src_ips = defaultdict(int)
    for r in records:
        src_ips[r.get('src_ip', 'unknown')] += 1
    
    for ip, count in sorted(src_ips.items(), key=lambda x: -x[1])[:5]:
        print(f"   {ip}: {count}")
    print()
    
    # Top IPs destination
    print("TOP 5 IPs DESTINATION")
    print("-" * 40)
    dst_ips = defaultdict(int)
    for r in records:
        dst_ips[r.get('dst_ip', 'unknown')] += 1
    
    for ip, count in sorted(dst_ips.items(), key=lambda x: -x[1])[:5]:
        print(f"   {ip}: {count}")
    print()
    
    # Detection de trafic anormal
    print("DETECTION DE TRAFIC ANORMAL")
    print("-" * 40)
    
    suspicious = [r for r in records if r.get('packets_per_second', 0) > 500 or r.get('bytes_per_second', 0) > 500000]
    
    if suspicious:
        print(f"Flux suspects detectes : {len(suspicious)}")
        for r in suspicious[:5]:
            print(f"   {r.get('src_ip')} -> {r.get('dst_ip')}: {r.get('packets_per_second', 0):.0f} pps, {r.get('bytes_per_second', 0):.0f} Bps")
        if len(suspicious) > 5:
            print(f"   ... et {len(suspicious) - 5} autres")
    else:
        print("Aucun flux suspect detecte (seuil: >500 pps ou >500KB/s)")
    
    print()
    print("=" * 60)


def main():
    """Point d'entree principal"""
    # Chemin par defaut
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_dir = os.path.join(project_dir, "data")
    default_path = os.path.join(data_dir, 'network_traffic.csv')
    
    # Argument optionnel pour le chemin
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
    else:
        filepath = default_path
    
    if not os.path.exists(filepath):
        print(f"Fichier non trouve : {filepath}")
        print("Lancez d'abord une experience avec ./run_expe.sh")
        sys.exit(1)
    
    print(f"Chargement de : {filepath}")
    records = load_dataset(filepath)
    analyze_dataset(records)


if __name__ == '__main__':
    main()
