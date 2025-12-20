package main

import (
	"context"
	"log"
	"time"

	"dutchlog-worker/api"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	address = "192.168.30.100:50051"
)

func main() {
	// gRPC 서버에 연결합니다. TLS를 사용하지 않으므로 insecure 옵션을 사용합니다.
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("서버에 연결할 수 없습니다: %v", err)
	}
	defer conn.Close()

	client := api.NewCryptoServiceClient(conn)

	// 5초의 타임아웃을 가진 context를 생성합니다.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()

	// 테스트할 평문 데이터
	originalPlaintext := "hello world, this is a test message!"
	log.Printf("원본 평문: %s", originalPlaintext)

	// 1. Encrypt RPC 호출
	log.Println("Encrypt RPC 호출 중...")
	encryptRes, err := client.Encrypt(ctx, &api.EncryptRequest{Plaintext: originalPlaintext})
	if err != nil {
		log.Fatalf("Encrypt RPC 호출 실패: %v", err)
	}
	log.Printf("암호문 토큰 수신: %s", encryptRes.GetCiphertextToken())

	// 2. Decrypt RPC 호출
	log.Println("Decrypt RPC 호출 중...")
	decryptRes, err := client.Decrypt(ctx, &api.DecryptRequest{CiphertextToken: encryptRes.GetCiphertextToken()})
	if err != nil {
		log.Fatalf("Decrypt RPC 호출 실패: %v", err)
	}
	log.Printf("복호화된 평문 수신: %s", decryptRes.GetPlaintext())

	// 3. HashData RPC 호출
	log.Println("HashData RPC 호출 중...")
	hashRes, err := client.HashData(ctx, &api.HashDataRequest{Data: originalPlaintext})
	if err != nil {
		log.Fatalf("HashData RPC 호출 실패: %v", err)
	}
	log.Printf("해시 데이터 수신: %s", hashRes.GetHashToken())

	// 4. HashPassword RPC 호출
	log.Println("HashPassword RPC 호출 중...")
	hashPasswordRes, err := client.HashPassword(ctx, &api.HashPasswordRequest{Password: originalPlaintext})
	if err != nil {
		log.Fatalf("HashPassword RPC 호출 실패: %v", err)
	}
	hashToken := hashPasswordRes.GetHashToken()
	log.Printf("해시 패스워드 수신: %s", hashToken)

	// 5. ComparePassword RPC 호출 (성공 케이스)
	log.Println("ComparePassword RPC (성공 케이스) 호출 중...")
	compareRes, err := client.ComparePassword(ctx, &api.ComparePasswordRequest{HashToken: hashToken, Password: originalPlaintext})
	if err != nil {
		log.Fatalf("ComparePassword RPC 호출 실패: %v", err)
	}
	log.Printf("패스워드 일치 여부: %v", compareRes.GetMatch())

	// 6. ComparePassword RPC 호출 (실패 케이스)
	log.Println("ComparePassword RPC (실패 케이스) 호출 중...")
	mismatchRes, err := client.ComparePassword(ctx, &api.ComparePasswordRequest{HashToken: hashToken, Password: "wrong-password"})
	if err != nil {
		log.Fatalf("ComparePassword RPC(실패 케이스) 호출 실패: %v", err)
	}
	log.Printf("비일치 패스워드 결과: %v", mismatchRes.GetMatch())

	// 3. 결과 검증
	if originalPlaintext == decryptRes.GetPlaintext() {
		log.Println("✅ 성공: 원본 평문과 복호화된 평문이 일치합니다!")
	} else {
		log.Println("❌ 실패: 원본 평문과 복호화된 평문이 다릅니다.")
		log.Printf("원본: %s", originalPlaintext)
		log.Printf("복호화 결과: %s", decryptRes.GetPlaintext())
	}
}
