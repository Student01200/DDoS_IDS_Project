from ddos_sentry.schema import FEATURES_20,LABEL_MAP
from ddos_sentry.evaluation.metrics import metrics

def test_features_unique():
    assert len(FEATURES_20)==20
    assert len(set(FEATURES_20))==20

def test_label_mapping():
    assert LABEL_MAP["UDP-lag"]=="UDPLag"
    assert LABEL_MAP["DrDoS_DNS"]=="DNS"

def test_binary_metrics():
    result=metrics(["BENIGN","Syn","UDP"],["BENIGN","BENIGN","UDP"],labels=["BENIGN","Syn","UDP"])
    assert result["binary_confusion_matrix"]==[[1,0],[1,1]]
