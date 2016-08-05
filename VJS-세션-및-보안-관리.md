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

## 세션 테이블 준비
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
	`data` TEXT NULL,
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

## 세션 처리용 클래스
이번 예제에서는 PHP를 사용할 것이므로 다음과 같은 세션 처리용 클래스 VSession를 만들고 VSession.php로 저장합니다.
이 클래스에서 사용한 소스는 [epsession GIT  저장소](https://github.com/oxnote/epsession)에서 다운로드할 수 있습니다.

```php
<?php
/*
 * Created By Moosun Ahn
 * http://git.vjs.kr
 */
if ( !class_exists( 'VSession' ) ) {
require_once "MYSQL.php";
  
  class VSession {
    public $SID='';
    public $EP='';
    public $TOKEN='';
    public $TOKEN2='';
    public $ERROR='';  //
    //최초 로그인시 id,pwd로 로그인
    //인증되면 md5(ep)를 저장하고 토큰을 발행한다.
 
    public function __construct() {
      $this->ERROR="";
      $this->db = new DB('linkwide', '', 'session');
      $this->EP = $_SERVER['REMOTE_ADDR'].":".$_SERVER['REMOTE_PORT'];
      if (isset($_REQUEST['vtoken'])) $this->TOKEN=$_REQUEST['vtoken'];
      if (isset($_REQUEST['vtoken2'])) $this->TOKEN2=$_REQUEST['vtoken2'];
    }

    //세션을 시작하면 사용자 아이디를 기반으로 기존 세션 데이터를 업데이트하고 새 키를 발급한다.
    //다음부터는 이 키를 이용하여 접속한다.
    public function start($userid, $timeout=20){
      $token=md5($userid.$this->EP);
      $result = $this->db->select('SELECT id From session WHERE userid=?',['userid'=>$userid],['%s']);
      if ($result) {
       $this->db->update('session',['token'=>$token,'ep'=>$this->EP,'timeout'=>$timeout],['%s','%s','%d'],['userid'=>$userid],['%s']);
      } else {
        $this->db->insert('session',['userid'=>$userid,'token'=>$token,'token2'=>md5($userid),'ep'=>$this->EP,'timeout'=>$timeout],['%s','%s','%s','%s','%d']);
      } 
      return '{"vtoken":"'.$token.'"}';
    }
  
   //최초 시도이면 token2를 요청한다.  
   public function check(){
      //find session and end point
      $session = $this->findSession();
      if (empty($session)){
        $this->ERROR="NO_SESSION";
        return false;
      } 

      if ($session[0]->timeout<$session[0]->elapsed){
        $this->ERROR="TIMEOUT";
        return false;        
      }
      if ($session[0]->ep != $_SERVER['REMOTE_ADDR'].":".$_SERVER['REMOTE_PORT'])
      {
        if (!empty($this->TOKEN2)){
          $this->ERROR="INVALID_TOKEN";
          return false;
        } 
        header('vtoken2 required', true, 300);
        return false;
      }
      //오류가 없으면 started_at을 수정한다.
      $this->db->query('UPDATE session SET started_at=now() WHERE token="'.$this->TOKEN.'"');
      return true;
    }
    
    //세션을 끝낸다.
    public function destroy(){
      if (empty($this->TOKEN)) return;
      $this->db->update('session', ['token'=>''],['%s'], ['token'=>$this->TOKEN],['%s']);         
    }
    
    private function findSession(){
      if (empty($this->TOKEN)){
        throw new Exception("Invalid Session Request", 1);
      }
      if (!empty($this->TOKEN2)){
        //TOken and token2가 같으면 EP 업데이트
        $result = $this->db->select('SELECT "'.$this->EP.'" as ep, timeout, TIMESTAMPDIFF(MINUTE,last_accessed_at,now()) as elapsed from session WHERE token=? AND token2=?',[$this->TOKEN,$this->TOKEN2],['%s','%s']);
        if ($result){
          $this->db->update('session', ['ep'=>$this->EP],['%s'], ['token2'=>$this->TOKEN2],['%s']);         
        }
      } else {
          $result = $this->db->select('SELECT ep, timeout, TIMESTAMPDIFF(MINUTE,last_accessed_at,now()) as elapsed from session WHERE token=?',[$this->TOKEN],['%s']);
      }
      return $result;
    }
    
    private function saveSession(){
      $result = $this->db->insert('session',['ep'=>$this->EP,'token'=>$this->TOKEN],['%s','%s']);
      print_r($result);
    }
    
  }
}
?>
```

## 세션 시작
VSeeion 클래스의 start 메서드로 세션을 시작합니다.
이때 Ajax 호출부에 token을 전달합니다. 이 과정은 쿠키를 전달하는 것과 같은 개념으로 생각하면 됩니다.
단, 쿠키를 설정하는 경우 브라우저가 알아서(?) 처리해주는데 반해 AJax 세션에서는 브라우저를 대신하여
직접 전달해준다는 것만 다릅니다.

### 서버측 코드
```php
//RESTful API 함수부분
function login(){
include "Login.php";
   $login = new Login('test','passwd');
   $isValid = $login->validate();
   if ($isValid){
     $s = new VSession();
     //test 계정 사용자의 세션 시작
     //만료시간 30분
     $token=$s->start('test',30);
     echo $token;
   } else {
     //로그인 실패 처리
   }
}
```

### 클라이언트측 코드
일반적인 ajax 호출 방법이 모두 적용되지만 여기에서는 vjs 기준으로 설명합니다.

```javascript
//v.sec.js에 포함되어 있는 CryptoJS를 이용해 아이디의 MD5해시를 저장
//vjs v3에서는 v.md5로 사용할 수 있음.
//이 정보는 엔드포인트가 달라져 엔드포인트 변경을 확인할때 서버로 함께
//전송됨
localStorage.setItem('vtoken2', CryptoJS.MD5('test').toString());

//비동기 연결 및 응답 처리
v.post(apiUri + 'login', {id:'test',passwd:'test'}).then(
  function(xhr, data){
     app.token=JSON.parse(data);
     //{vtoken:서버전달 토큰} 생성됨
  }).error(function(err, xhr, status){
    //위 코드에서는 에러를 전달하지 않음.
});
```

## 세션 사용

### 서버측 코드
VSession의 check함수를 이용합니다.
check()함수는 세션이 유효하면 true, 아니면 false를 리턴합니다.
한가지 예외는 EP가 변경되어 원래의 브라우저인지 확인할 수 없을때 내부적으로
300 코드를 전송합니다. 이 경우 false가 반환되지만 오류 처리는 하지 않습니다.
false가 전달될때 실패한 이유는 VSession->ERROR 전역 변수에 저장됩니다.
```php
function stest(){
  $s = new VSession();
  //true이면 성공처리
  if ($s->check()) echo 'success';
  else {
    if (!empty($s->ERROR)){
       //에러처리
       echo $s->ERROR;
    }
  }
}
```

### 클라이언트측 코드

```javascript
function onSuccess(xhr,data){
   //성공처리
}
var data = {여러데이터};
v.extend(data, app.token);
v.post(apiUri + 'stest',data).then(onSuccess)
  .error(function(err, xhr){
    if(xhr.status==300){
       //vtoken과 vtoken2를 함께 전송
       data['vtoken2']=localStorage.getItem('vtoken2');
       v.post(apiUri + 'stest',data).then(onSuccess)
       .error(err){
          console.log(err);    
       }
     }
   }
});
```

## 세션 종료

서버에서는 VSession.destroy()를 호출합니다.

### 서버측 코드
```php
function logout(){
  $s = new VSession();
  $s->destroy();
}
```

### 클라이언트측 코드
```javascript
v.post(apiUri+'logout',{vtoken:...});
```


