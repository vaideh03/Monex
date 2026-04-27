import logging
from waitress import serve
from app import app

# Set up basic logging for Waitress
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger('waitress')
logger.setLevel(logging.INFO)

if __name__ == '__main__':
    port = 5000
    print(f"Starting Sentinel Monex SOC with Waitress on http://0.0.0.0:{port}...")
    serve(app, host='0.0.0.0', port=port, threads=6)
