# 세션 관리 및 보안 정책

VJS는 ajax 기반 비동기 솔루션이므로 일반적으로 쿠키를 이용해 세션을 관리하는 기존의 방법을 사용하는데 어려움이 있습니다.
또한 쿠키를 이용해 세션키를 전송하는 방식 자체가 안전하지도 않기 때문에 별도의 세션 관리 정책을 제안합니다.
이 방법을 사용하는 것은 개발자의 자유이며 다른 방식으로 변형해 사용해도 무방합니다.

## 세션이란?
원래 네크워크입장에서의 세션은 단말(라우터의 IP와 Port)간의 연결을 의미합니다. 이 경우 브라우저(또는 이를 사용하는 클라이언트)는 
동일한 IP와 Port를 유지하면 동일 세션에 존재한다고 할 수 있습니다.
그러나 모바일 환경이나 기타 다른 이유로 단말 정보가 변경되는 일이 잦아지고 브라우저 창(탭)이 바뀔 때 마다 달라지는 불편함이 있어
세션 정보를 유지하는데 어려움이 있어 이를 클라이언트에 저장하고 클라이언트가 자신의 세션을 입증하기 위해 쿠키와 같은 형태로 세션키를 
전달하는 방식이 많이 사용됩니다.

## 쿠키는 쉽게 노출됩니다.
쿠키를 이용해 세션을 이용하는 경우 HTTP 헤더에 쿠키 정보를 실어보내기 때문에 Fiddler나 기타 패킷 감시 프로그램을 통해 쉽게 노출되는
취약점이 있습니다.

## 초기 로그인 정보 및 자격 취득 과정
통상적으로 로그인합니다. 이때 서버는 접속자의 최종 단말 정보(IP:PORT)를 이용해 세션을 만듭니다. 
세션 정보는 DB를 이용해 저장하도록 하겠습니다. 필요에 따라 다른 방식으로도 가능하지만 일단
여기에서는 MYSQL 데이터베이스에 세션 정보를 관리하는 예를 들어 설명합니다.

## 데이터베이스 및 테이블 준비
아래 스크립트를 이용해 세션을 저장할 테이블을 만듭니다.

```sql
CREATE TABLE `session` (
	`id` INT(11) NOT NULL AUTO_INCREMENT COMMENT '고유일련번호',
	`ep` VARCHAR(30) NOT NULL COMMENT '엔드포인트',
	`token` VARCHAR(50) NOT NULL COMMENT '세션토큰',
	`token2` VARCHAR(50) NOT NULL COMMENT 'EP변경인증토큰',
	`userid` VARCHAR(20) NOT NULL COMMENT '사용자아이디',
	`timeout` INT(11) NOT NULL DEFAULT '10' COMMENT '세션타임아웃',
	`started_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '세션시작시간',
	`last_accessed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '자동업데이트시간',
	PRIMARY KEY (`id`),
	UNIQUE INDEX `token` (`token`, `token2`),
	UNIQUE INDEX `userid` (`userid`)
)
COMMENT='세션 데이터베이스'
COLLATE='utf8_general_ci'
ENGINE=InnoDB
AUTO_INCREMENT=14
;
```


```php
//사용자 정보가 올바르면


