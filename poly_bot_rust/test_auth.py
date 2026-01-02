# test_auth.py
import os
from dotenv import load_dotenv
from py_clob_client.client import ClobClient
from py_clob_client.builder import BuilderConfig

def test_api_auth():
    """
    Polymarket L2 (Builder API Key) 인증을 최종 테스트합니다.
    """
    # 1. 1.env 파일에서 인증 정보를 불러옵니다.
    load_dotenv(dotenv_path="1.env")

    api_key = os.getenv("POLY_API_KEY")
    secret = os.getenv("POLY_SECRET")
    passphrase = os.getenv("POLY_PASSPHRASE")

    if not all([api_key, secret, passphrase]):
        print("🚨 오류: 1.env 파일에 POLY_API_KEY, POLY_SECRET, POLY_PASSPHRASE가 모두 있는지 확인하세요.")
        return

    print("인증 정보 로드 완료. BuilderConfig를 생성하고 클라이언트를 초기화합니다...")

    try:
        # 1. BuilderConfig 객체를 생성합니다.
        #    Builder API 키는 이 객체로 감싸서 전달해야 합니다.
        builder_config = BuilderConfig(
            local_builder_creds={
                "key": api_key,
                "secret": secret,
                "passphrase": passphrase
            }
        )

        # 2. ClobClient를 초기화할 때 'builder_config' 인자를 사용합니다.
        client = ClobClient(
            host="https://clob.polymarket.com",
            builder_config=builder_config
        )

        print("클라이언트 초기화 완료. 계정 정보를 가져옵니다...")
        
        # 3. 인증이 필요한 간단한 엔드포인트를 호출합니다.
        account_data = client.get_account()

        print("\n✅ 인증 성공!")
        print("계정 정보:")
        print(account_data)

    except Exception as e:
        print(f"\n🚨 인증 실패!")
        print(f"오류 메시지: {e}")

if __name__ == "__main__":
    test_api_auth()
