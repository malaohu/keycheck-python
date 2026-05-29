import sys
import os

sys.path.insert(0, r"d:\Project\python3\aaa\keycheck-python")
from keycheck.pidgenx import PidGenX
from keycheck.config_parser import get_config_parser

def main():
    px = PidGenX()
    print("Is available:", px.is_available)
    
    key = "XBW6K-7NMDB-789PX-2JD8P-8XCKM"
    
    config_parser = get_config_parser()
    configs = config_parser.get_all_configs()
    print(f"Total configs loaded: {len(configs)}")
    
    for config in configs:
        pkey_path = config_parser.get_pkeyconfig_path(config)
        if not os.path.exists(pkey_path):
            continue
            
        res = px.check_key(key, pkey_path)
        print(f"[{config.config_name}] -> Error: {res.is_error} | Msg: {res.error_message} | EPID: {res.ep_id}")
        if not res.is_error and res.ep_id:
            print("FOUND VALID MATCH!")
            print("Product ID:", res.product_id)
            break

if __name__ == '__main__':
    main()
