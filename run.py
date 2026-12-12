"""Point d'entrée : python run.py"""
import argparse
import threading
import webbrowser

from memoryscope.app import create_app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MemoryScope AI")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    url = f"http://127.0.0.1:{args.port}"
    print(f"\n  MemoryScope AI : {url}\n  Ctrl+C pour arrêter.\n")
    if not args.no_browser:
        threading.Timer(1.2, webbrowser.open, [url]).start()
    # Écoute locale uniquement : les preuves ne doivent pas être exposées sur le réseau.
    create_app().run(host="127.0.0.1", port=args.port, threaded=True)
