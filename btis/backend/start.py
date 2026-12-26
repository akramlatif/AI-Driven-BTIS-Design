"""Start a single BTIS server or initialize its data without serving requests."""
import argparse
import os


def main():
    parser = argparse.ArgumentParser(description='BTIS')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5000)
    parser.add_argument('--setup', '--init-db', action='store_true')
    parser.add_argument('--demo', action='store_true', help='Use isolated synthetic data')
    args = parser.parse_args()
    if args.demo:
        os.environ['BTIS_DEMO'] = '1'
    from app import app, initialize_system, scheduler, socketio
    initialize_system()
    if not args.setup:
        scheduler.start()
        try:
            socketio.run(app, host=args.host, port=args.port, use_reloader=False,
                         allow_unsafe_werkzeug=args.host in ('127.0.0.1', 'localhost'))
        finally:
            scheduler.shutdown()


if __name__ == '__main__':
    main()
