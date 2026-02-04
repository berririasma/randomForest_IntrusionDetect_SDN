# 🌐 Environnement Expérimental SDN pour Détection d'Intrusions

Ce projet fournit un environnement complet pour l'étude des attaques réseau dans un contexte SDN (Software-Defined Networking).

## 📋 Table des matières

1. [Prérequis](#prérequis)
2. [Architecture](#architecture)
3. [Installation](#installation)
4. [Utilisation](#utilisation)
5. [Description des composants](#description-des-composants)
6. [Génération de données](#génération-de-données)

---

## 🔧 Prérequis

- **Linux** (Ubuntu 20.04+ recommandé)
- **Python 3.9+**
- **Mininet** 2.3+
- **Open vSwitch** (OVS)
- **Ryu SDN Framework** 4.34

### Vérification de l'installation

```bash
# Vérifier Mininet
sudo mn --version

# Vérifier OVS
ovs-vsctl --version

# Activer l'environnement virtuel et vérifier Ryu
source ryu_env/bin/activate
python -c "import ryu; print('Ryu OK')"
```

---

## 🏗️ Architecture

### Topologie réseau

```
          s1 (Core Switch)
         /  \
       s2    s3 (Aggregation Switches)
      / \    /\
    h1  h2  h3  h5
        |       |
       h4      (Attaquant)
```

- **Switches** : 3 switches OpenFlow (s1, s2, s3)
- **Hôtes normaux** : h1, h2, h3, h4 (10.0.0.1 - 10.0.0.4)
- **Hôte attaquant** : h5 (10.0.0.5)
- **Contrôleur** : Ryu avec monitoring

### Composants

| Composant | Fichier | Description |
|-----------|---------|-------------|
| Topologie | `topos/network_topo.py` | Définition de la topologie Mininet |
| Contrôleur | `controllers/monitoring_controller.py` | Contrôleur Ryu avec collecte de métriques |
| Expérience | `scripts/run_experiment.py` | Script d'expérimentation complet |
| Trafic normal | `scripts/generate_normal_trafic.py` | Génération de trafic légitime |
| Attaques | `scripts/generate_attacks.py` | Génération d'attaques DoS |
| Utilitaires | `scripts/utils.py` | Fonctions utilitaires |

---

## 🚀 Installation

```bash
# 1. Cloner ou accéder au projet
cd /chemin/vers/cassiop

# 2. Installer les dépendances système (si nécessaire)
sudo ./install.sh

# 3. Activer l'environnement virtuel
source ryu_env/bin/activate

# 4. Vérifier l'installation
./diagnose.sh
```

---

## 📖 Utilisation

### Lancement rapide (recommandé)

```bash
# Exécute l'expérience complète : contrôleur + topologie + trafic + attaques
sudo ./run_expe.sh
```

### Lancement manuel (pour debug)

```bash
# Terminal 1 : Lancer le contrôleur
source ryu_env/bin/activate
ryu-manager controllers/monitoring_controller.py --verbose

# Terminal 2 : Lancer l'expérience
sudo -E env "PATH=$PATH" python3 scripts/run_experiment.py
```

### Scripts individuels

```bash
# Générer uniquement du trafic normal
sudo python3 scripts/generate_normal_trafic.py

# Générer uniquement des attaques
sudo python3 scripts/generate_attacks.py
```

---

## 📁 Description des composants

### 1. Topologie SDN (`topos/network_topo.py`)

Définit une topologie en arbre avec :
- 3 switches OpenFlow
- 5 hôtes (3 normaux + 2 potentiellement attaquants)
- Liens avec bande passante configurée

```python
# Structure de la classe
class SecurityTopo(Topo):
    def build(self):
        # Core switch s1
        # Aggregation switches s2, s3
        # Hôtes h1-h5
```

### 2. Contrôleur de monitoring (`controllers/monitoring_controller.py`)

Contrôleur Ryu qui :
- Gère les flux OpenFlow (learning switch L2)
- Collecte les statistiques toutes les 5 secondes
- Génère un fichier CSV avec les métriques

**Métriques collectées :**
- `timestamp` : Horodatage
- `src_ip`, `dst_ip` : Adresses IP source/destination
- `src_port`, `dst_port` : Ports source/destination
- `protocol` : TCP, UDP ou OTHER
- `packet_count` : Nombre de paquets
- `byte_count` : Nombre d'octets
- `duration` : Durée du flux
- `packets_per_second` : Débit en paquets/s
- `bytes_per_second` : Débit en octets/s
- `label` : normal/attack

### 3. Génération de trafic normal (`scripts/generate_normal_trafic.py`)

Génère du trafic légitime :
- **Ping** : ICMP entre hôtes (intervalle 0.3-0.5s)
- **Iperf** : Flux TCP de 30 secondes

### 4. Génération d'attaques (`scripts/generate_attacks.py`)

Attaques disponibles :

| Type | Description | Commande |
|------|-------------|----------|
| ICMP Flood | Ping flood (-f) | `ping -f -c 1000 <cible>` |
| TCP Flood | Connexions TCP massives | `nc -w 1 <cible> 80` en boucle |

### 5. Expérience complète (`scripts/run_experiment.py`)

Orchestration en 3 phases :
1. **Phase 1** (30s) : Trafic normal (ping + iperf)
2. **Phase 2** (20s) : Attaques (ICMP flood + TCP flood)
3. **Phase 3** (10s) : Vérification retour à la normale

---

## 📊 Génération de données

### Fichier de sortie

Le contrôleur génère `network_traffic.csv` avec les métriques réseau.

### Format du CSV

```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packet_count,byte_count,duration,packets_per_second,bytes_per_second,label
2026-01-28 15:30:00,10.0.0.1,10.0.0.2,5001,34567,TCP,1000,150000,10.5,95.24,14285.71,normal
2026-01-28 15:30:05,10.0.0.5,10.0.0.1,0,0,OTHER,5000,420000,5.0,1000.0,84000.0,attack
```

### Fichiers de logs

```
logs/
├── controller.log      # Logs du contrôleur Ryu

/tmp/
├── ping_h1_h2.log      # Logs des pings
├── iperf_server.log    # Logs serveur iperf
├── iperf_client.log    # Logs client iperf
├── attack_icmp_flood.log   # Logs attaque ICMP
├── attack_tcp_flood.log    # Logs attaque TCP
```

---

## 🔍 Analyse des résultats

### Visualisation rapide

```bash
# Afficher les premières lignes du dataset
head -20 network_traffic.csv

# Compter les enregistrements
wc -l network_traffic.csv

# Filtrer les attaques (si labellisées)
grep ",attack" network_traffic.csv
```

### Détection de trafic suspect

Le contrôleur logge automatiquement les flux avec :
- `packets_per_second > 1000`
- `bytes_per_second > 1,000,000`

---

## 🛠️ Dépannage

### Erreur "Controller not reachable"

```bash
# Vérifier que le contrôleur tourne
ps aux | grep ryu-manager

# Vérifier le port 6653
netstat -tlnp | grep 6653
```

### Erreur Mininet

```bash
# Nettoyer Mininet
sudo mn -c

# Tuer les processus résiduels
sudo killall controller ovs-testcontroller
```

### Vérifier l'environnement

```bash
./diagnose.sh
```

---

## 📚 Références

- [Ryu SDN Framework](https://ryu-sdn.org/)
- [Mininet Documentation](http://mininet.org/)
- [OpenFlow Specification](https://opennetworking.org/software-defined-standards/specifications/)

---

## 📝 Licence

Projet éducatif - Usage académique uniquement.
