import pyshark
import argparse
import os

def obtener_argumento():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer - Analiza archivos PCAP/CAP y calcula riesgo por IP."
    )

    parser.add_argument(
        "archivo",
        help="Archivo .pcap o .cap a analizar"
    )
        
        

    parser.add_argument(
        "-o", "--output",
        default="reporte.csv",
        help="Nombre del archivo CSV de salida. Default: reporte.csv"
    )

    parser.add_argument(
        "--top",
        type=int,
        default=3,
        help="Cantidad de Top Talkers a mostrar. Default: 3"
    )

    return parser.parse_args()

args = obtener_argumento()
archivo_pcap = args.archivo
archivo_salida = args.output
top_n = args.top



if not os.path.exists(archivo_pcap):
    print("❌ Archivo no encontrado:", archivo_pcap)
    

def procesar_pcap(archivo_pcap):
    cap = pyshark.FileCapture(archivo_pcap)

    conteo = {}
    tiempos_por_ip = {}

    print(f"\n🔍 Analizando archivo: {archivo_pcap}\n")

    for i, packet in enumerate(cap):
    

        try:

            ip = packet.ip.src
            tiempo = packet.sniff_time

            # Mostrar solo los primeros 5 paquetes como inspección inicial
            if i < 5:
                print(f"Paquete {i + 1}")
                print("Tiempo:", tiempo)
                print("IP Origen:", packet.ip.src)
                print("IP Destino:", packet.ip.dst)
                print("-" * 30)
        
            # Conteo de paquetes por IP origen
            if ip in conteo:
                conteo[ip] += 1
            else:
                conteo[ip] = 1

            # Guardar timestamps por IP
            if ip not in tiempos_por_ip:
                tiempos_por_ip[ip] = []

            tiempos_por_ip[ip].append(tiempo)
    
        except AttributeError:
            continue
    
    cap.close()

    return conteo, tiempos_por_ip

conteo, tiempos_por_ip = procesar_pcap(archivo_pcap)

for ip, tiempos in tiempos_por_ip.items():
    print(ip, "->", len(tiempos), "eventos")

def detectar_rafagas_sospechosas(tiempos_por_ip):
    ips_sospechosas_tiempo = {}

    for ip, tiempos in tiempos_por_ip.items():

        if ip.startswith("192.168.") or ip.startswith("10."):
            continue

        for i in range(len(tiempos) - 2):
            diferencia = tiempos[i + 2] - tiempos[i]

            if diferencia.total_seconds() <= 5:
                if ip not in ips_sospechosas_tiempo:
                    ips_sospechosas_tiempo[ip] = []

                ips_sospechosas_tiempo[ip].append(diferencia.total_seconds())

                print("🚨 POSIBLE RAFAGA SOSPECHOSA:", ip, "-", diferencia.total_seconds(), "segundos")

    return ips_sospechosas_tiempo

ips_sospechosas_tiempo = detectar_rafagas_sospechosas(tiempos_por_ip)
                
ips_sospechosas = {}

def calcular_risk_score(conteo, ips_sospechosas_tiempo):
    risk_score = {}

    for ip, cantidad in conteo.items():

        score = 0

        if ip.startswith("192.168.") or ip.startswith("10."):
            tipo = "INTERNA"
        else:
            tipo = "EXTERNA"

        if tipo == "EXTERNA":
            score += 2

        if cantidad >= 10:
            score += 3

        elif cantidad >= 5:
            score += 2

        if ip in ips_sospechosas_tiempo:
            score += 5

        risk_score[ip] = score

    return risk_score

risk_score = calcular_risk_score(conteo, ips_sospechosas_tiempo)

def exportar_csv(risk_score, conteo, archivo_salida):
    with open(archivo_salida, "w") as f:
        f.write("IP, Score, Nivel, Eventos\n")

        for ip, score in risk_score.items():

            if score >= 8:
                nivel = "ALTO"
            elif score >= 5:
                nivel = "MEDIO"
            else:
                nivel = "BAJO"

            eventos = conteo[ip]

            f.write(f"{ip}, {score}, {nivel}, {eventos}\n")
    
    print(f"📄 Reporte guardado en {archivo_salida}")


#    if tipo == "EXTERNA":
#    
#        if cantidad >= 10:
#            print("🚨 ALERTA ALTA:", ip, "-", cantidad)
#            ips_sospechosas[ip] = cantidad
#
#        elif cantidad >= 5:
#            print("⚠️ ALERTA MEDIA:", ip, "-", cantidad)
#            ips_sospechosas[ip] = cantidad
#
#        else:
#            print("🟢 EXTERNA NORMAL:", ip, "-", cantidad)

print("\n📊 Conteo por IP:")
for ip, cantidad in conteo.items():
    print(ip, "->", cantidad)

print("\n⏱️ Eventos por IP:")
for ip, tiempos in tiempos_por_ip.items():
    print(ip, "->", len(tiempos), "eventos")

print("\nResumen de IPs sospechosas:")
print(ips_sospechosas)

print("\nResumen de ráfagas sospechosas:")

for ip, rafagas in ips_sospechosas_tiempo.items():
    print(ip, "->", rafagas)

print("\nTop Talkers:")

top_talkers = sorted(conteo.items(), key=lambda item: item[1], reverse=True)

for ip, cantidad in top_talkers[:top_n]:
    print(ip, "->", cantidad, "paquetes")

print("\nTop Talkers EXTERNOS:")

externos = []

for ip, cant in conteo.items():
    if not ip.startswith("192.168.") and not ip.startswith("10."):
        externos.append((ip, cant))

top_externos = sorted(externos, key=lambda item: item[1], reverse=True)

for ip, cantidad in top_externos:
    print(ip, "->", cantidad, "paquetes")


print("\nRisk Score por IP:")

for ip, score in risk_score.items():
    if score >= 8:
        nivel = "🔴 ALTO"
    elif score >= 5:
        nivel = "🟠 MEDIO"
    else:
        nivel = "🟢 BAJO"

    print(ip, "->", score, "|", nivel)

exportar_csv(risk_score, conteo, archivo_salida)

print("\n✅ Análisis completado\n")