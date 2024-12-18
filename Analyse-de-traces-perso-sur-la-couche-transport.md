# Analyse des connexions TCP et UDP avec Wireshark

![image](https://github.com/user-attachments/assets/d7abd28c-e3d8-42dc-918b-e0d515104fa4)
![image](https://github.com/user-attachments/assets/0707308b-8f9c-48b0-9543-10ae54457d55)


## Section 1 : Analyse d’une connexion TCP

### 1.1 Description de l’échange
- **Participants :**  
  - **Source :** `192.168.0.119`  
  - **Destination :** `140.82.113.25`  
- **Ports :**  
  - **Port source (client) :** `63183`  
  - **Port destination (serveur) :** `443` (HTTPS).

---

### 1.2 Ouverture de connexion (3-Way Handshake)
L'ouverture de la connexion suit le processus **SYN -> SYN-ACK -> ACK**.

Paquet SYN (Frame 960)
   * Numéro de séquence : 0.
   * Window Size : 64240.
   * Options TCP :
      - Maximum Segment Size (MSS) : 1460 octets.
      - Window Scale : 8 (multiplication par 256).
      - SACK (Selective Acknowledgment) : Permis.

* Ports :
      - Source : 63183 (client).
      - Destination : 443 (serveur).

Paquet SYN-ACK (Frame 970)
* Numéro de séquence : 0.
* Numéro d’ack : 1 (confirmant la réception du SYN du client).
* Window Size : 65535.
* Ports :
      - Source : 443 (serveur).
      - Destination : 63183 (client).

Paquet ACK (Frame 971)
* Numéro de séquence : 1.
* Numéro d’ack : 1.
* Window Size : 262656.
* Ports :
      - Source : 63183 (client).
      - Destination : 443 (serveur).

---

### 1.3 Échange de données

Après l’ouverture, la transmission des données s’effectue avec l’évolution des numéros de séquence et d'ack. Voici un exemple typique :

Exemple de paquet de données (Frame 972)
* Numéro de séquence : 1.
* Numéro d'ack : 1.
* Taille des données : 1460 octets.
* Window Size : 262656.

Accusé de réception par le serveur (Frame 973)

* Numéro de séquence : 1.
* Numéro d'ack : 1461 (confirmant la réception des 1460 octets envoyés par le client).

Ce mécanisme de suivi garantit la fiabilité de la transmission des données. 
Les numéros de séquence évoluent au fil des échanges. Exemple : `Seq=1437 Ack=1794`.

---

### 1.4 Fermeture de connexion

La fermeture de la connexion s’effectue de manière propre avec un 4-way handshake :

Paquet FIN-ACK (Frame 1173)
* Numéro de séquence : 4394.
* Numéro d'ack : 3393.
* Window Size : 80896.
* Ports :
   - Source : 443 (serveur).
   - Destination : 63183 (client).

Paquet ACK final (par le client)
* Numéro d'ack : 4395 (confirmant la réception du FIN du serveur).

---

### 1.5 Informations sur les fenêtres TCP
- **Taille initiale de la fenêtre :** `Win=1026` avec facteur d’échelle `256` (frame 971).  
- **Taille réelle :** `262656`.  

---

### 1.6 Protocole au-dessus de TCP
Le protocole **TLS 1.3** est utilisé pour chiffrer les données échangées (HTTPS).

---

## Section 2 : Analyse d’une transmission UDP

![image](https://github.com/user-attachments/assets/db75a240-be4c-4738-a78d-885e86725f5a)
![image](https://github.com/user-attachments/assets/cbb0cb0a-7ede-4fca-b3cc-f10fe118c18d)


### 2.1 Description de l’échange


1. Paquet 69 :

* Port source : 63002
* Port destination : 53 (serveur DNS)
* Longueur : 98 octets
* Checksum : 0xcb59 (non vérifié)

2. Paquet 70 :

* Port source : 53 (serveur DNS)
* Port destination : 63002
* Longueur : 165 octets
* Checksum : 0xcdcd (non vérifié)

3. Paquet 71 :

* Port source : 63003
* Port destination : 53
* Longueur : 40 octets
* Checksum : 0xcb1f (non vérifié)

4. Paquet 72 :

* Port source : 53 (serveur DNS)
* Port destination : 63003
* Longueur : 384 octets
* Checksum : 0x5fe4 (non vérifié)

5. Paquet 73 :

* Port source : 63004
* Port destination : 53
* Longueur : 40 octets
* Checksum : 0xcb1f (non vérifié)

5. Paquet 74 :

* Port source : 53 (serveur DNS)
* Port destination : 63004
* Longueur : 152 octets
* Checksum : 0x013b (non vérifié)

---

### 2.2 Structure de l'en-tête UDP
  

| **Champ**             | **Valeur**            | **Description**                      |
|-----------------------|-----------------------|-------------------------------------|
| **Source Port**       | `63002`              | Port d'origine du client.            |
| **Destination Port**  | `53`                 | Port du serveur DNS.                 |
| **Length**            | `98`                 | Taille totale du paquet UDP.         |
| **Checksum**          | `0xcb59`             | Vérifie l'intégrité des données.     |

---

Explication des champs d’en-tête UDP

1. Port source :
   * Ce champ identifie l'application ou le processus à l'origine de l'envoi du paquet. 
     Par exemple :
         - Les ports 63002, 63003, et 63004 correspondent aux clients qui envoient les requêtes.
         - Le port 53 est utilisé typiquement pour les serveurs DNS.

2. Port destination :
   * Ce champ identifie l'application ou le service cible qui recevra le paquet. Dans ce cas, le port 53 indique que les paquets sont destinés à un serveur DNS.

3. Longueur :
   * Représente la taille totale du paquet UDP, incluant l'en-tête et les données. 
   * les tailles varient entre 40 octets et 384 octets, selon le contenu des paquets.

4. Checksum :
   * Ce champ sert à vérifier l’intégrité des données transmises. Dans Wireshark, les checksums apparaissent parfois comme "non vérifiés", ce qui est généralement dû à une absence de validation côté interface réseau lors de la capture.

***

**Rôle du DNS**

Le DNS (Domain Name System) est utilisé pour résoudre des noms de domaine (par exemple, `www.google.com`) en adresses IP (par exemple, 8.8.8.8).

**Pourquoi DNS utilise UDP ?**

1. Rapidité :

   * Les requêtes DNS doivent être traitées rapidement, et UDP permet de minimiser les délais car il n’y a pas de connexion préalable comme avec TCP.

2. Simplicité :

   * Les requêtes DNS sont souvent de petite taille, ce qui les rend adaptées à UDP.

3. Tolérance aux pertes :

   * En cas de perte de paquet, le client peut simplement renvoyer la requête sans nécessiter de retransmission gérée par UDP.

***

Aucune détection de perte na été observée.




