#!/usr/bin/env python3
"""
Utilitaires pour les expériences SDN
====================================

Ce module fournit des fonctions utilitaires pour :
- La gestion des logs
- L'analyse des fichiers CSV de métriques réseau
- Les fonctions d'aide pour Mininet

Auteur: Cassiop Project
Date: 2026
"""
import csv
import os
import time
from datetime import datetime


def ensure_directory(path):
    """
    Crée un répertoire s'il n'existe pas.
    
    Args:
        path (str): Chemin du répertoire à créer
    
    Returns:
        str: Chemin absolu du répertoire
    """
    abs_path = os.path.abspath(path)
    if not os.path.exists(abs_path):
        os.makedirs(abs_path)
    return abs_path


def timestamp_filename(prefix, extension='log'):
    """
    Génère un nom de fichier avec timestamp.
    
    Args:
        prefix (str): Préfixe du nom de fichier
        extension (str): Extension du fichier (sans le point)
    
    Returns:
        str: Nom de fichier avec timestamp
    
    Example:
        >>> timestamp_filename('attack', 'csv')
        'attack_20260128_153042.csv'
    """
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    return f"{prefix}_{ts}.{extension}"


def read_network_csv(filepath):
    """
    Lit un fichier CSV de métriques réseau.
    
    Args:
        filepath (str): Chemin vers le fichier CSV
    
    Returns:
        list[dict]: Liste des enregistrements sous forme de dictionnaires
    """
    records = []
    with open(filepath, 'r', newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Convertir les types numériques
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


def analyze_traffic_stats(records):
    """
    Analyse basique des statistiques de trafic.
    
    Args:
        records (list[dict]): Liste des enregistrements du CSV
    
    Returns:
        dict: Statistiques agrégées
    """
    if not records:
        return {}
    
    total_packets = sum(r.get('packet_count', 0) for r in records)
    total_bytes = sum(r.get('byte_count', 0) for r in records)
    
    normal_count = sum(1 for r in records if r.get('label') == 'normal')
    attack_count = sum(1 for r in records if r.get('label') == 'attack')
    
    # Calcul des moyennes
    avg_pps = sum(r.get('packets_per_second', 0) for r in records) / len(records)
    avg_bps = sum(r.get('bytes_per_second', 0) for r in records) / len(records)
    
    return {
        'total_records': len(records),
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'normal_records': normal_count,
        'attack_records': attack_count,
        'avg_packets_per_second': round(avg_pps, 2),
        'avg_bytes_per_second': round(avg_bps, 2)
    }


def wait_for_controller(host, port=6653, timeout=30):
    """
    Attend que le contrôleur SDN soit prêt.
    
    Args:
        host (str): Adresse IP du contrôleur
        port (int): Port du contrôleur (défaut: 6653)
        timeout (int): Timeout en secondes
    
    Returns:
        bool: True si le contrôleur est accessible, False sinon
    """
    import socket
    
    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return True
        except socket.error:
            pass
        time.sleep(1)
    return False


def get_host_ip(net, hostname):
    """
    Récupère l'IP d'un hôte Mininet.
    
    Args:
        net: Instance Mininet
        hostname (str): Nom de l'hôte
    
    Returns:
        str: Adresse IP de l'hôte ou None
    """
    try:
        host = net.get(hostname)
        return host.IP()
    except Exception:
        return None


def run_ping(host, target_ip, count=5, interval=0.5, background=False):
    """
    Exécute un ping depuis un hôte Mininet.
    
    Args:
        host: Instance de l'hôte Mininet
        target_ip (str): IP cible
        count (int): Nombre de paquets
        interval (float): Intervalle entre paquets
        background (bool): Exécuter en arrière-plan
    
    Returns:
        str: Résultat du ping (si pas en background)
    """
    cmd = f'ping -c {count} -i {interval} {target_ip}'
    if background:
        host.cmd(f'{cmd} > /dev/null 2>&1 &')
        return None
    return host.cmd(cmd)


def run_iperf_server(host, port=5001):
    """
    Démarre un serveur iperf sur un hôte.
    
    Args:
        host: Instance de l'hôte Mininet
        port (int): Port d'écoute
    """
    host.cmd(f'iperf -s -p {port} > /dev/null 2>&1 &')


def run_iperf_client(host, server_ip, port=5001, duration=10, background=False):
    """
    Lance un client iperf vers un serveur.
    
    Args:
        host: Instance de l'hôte Mininet
        server_ip (str): IP du serveur iperf
        port (int): Port du serveur
        duration (int): Durée du test en secondes
        background (bool): Exécuter en arrière-plan
    
    Returns:
        str: Résultat (si pas en background)
    """
    cmd = f'iperf -c {server_ip} -p {port} -t {duration}'
    if background:
        host.cmd(f'{cmd} > /dev/null 2>&1 &')
        return None
    return host.cmd(cmd)


def icmp_flood(host, target_ip, count=1000, log_file=None):
    """
    Exécute une attaque ICMP flood (ping flood).
    
    ⚠️  ATTENTION: À utiliser uniquement dans un environnement de test contrôlé.
    
    Args:
        host: Instance de l'hôte Mininet attaquant
        target_ip (str): IP cible
        count (int): Nombre de paquets
        log_file (str): Fichier de log optionnel
    """
    redirect = f'> {log_file} 2>&1' if log_file else '> /dev/null 2>&1'
    host.cmd(f'ping -f -c {count} {target_ip} {redirect} &')


def tcp_flood(host, target_ip, port=80, connections=100, log_file=None):
    """
    Exécute une attaque TCP flood simple (syn flood basique).
    
    ⚠️  ATTENTION: À utiliser uniquement dans un environnement de test contrôlé.
    
    Args:
        host: Instance de l'hôte Mininet attaquant
        target_ip (str): IP cible
        port (int): Port cible
        connections (int): Nombre de connexions
        log_file (str): Fichier de log optionnel
    """
    redirect = f'> {log_file} 2>&1' if log_file else '> /dev/null 2>&1'
    host.cmd(f'for i in $(seq 1 {connections}); do nc -w 1 {target_ip} {port} 2>/dev/null & done {redirect}')


if __name__ == '__main__':
    # Test des fonctions
    print("=== Test des utilitaires ===")
    print(f"Timestamp filename: {timestamp_filename('test', 'csv')}")
    print(f"Directory: {ensure_directory('/tmp/sdn_test')}")
