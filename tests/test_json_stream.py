import io,json,unittest
from armport.json_stream import selected_json
from armport.errors import InputError

class JsonStreamTests(unittest.TestCase):
    def test_selection_is_independent_of_chunks_order_and_escaped_strings(self):
        document={'unselected':[{'x':list(range(100))} for _ in range(20)],'libraries':[{'instructions':[{'number':123456789,'label':'line\nquoted"\\é','flag':True,'none':None},{'number':-123.45e6}], 'library':'test'}],'schema':'test'}
        text=json.dumps(document,ensure_ascii=False)
        patterns=[('schema',),('libraries','*','library'),('libraries','*','instructions','*')]
        expected=[(('libraries',0,'instructions',i),v) for i,v in enumerate(document['libraries'][0]['instructions'])]+[(('libraries',0,'library'),'test'),(('schema',),'test')]
        for chunk in (1,2,7,65536):
            self.assertEqual(list(selected_json(io.StringIO(text),patterns,chunk_size=chunk)),expected)

    def test_malformed_unselected_content_and_duplicate_keys_cannot_hide(self):
        for text in ('{"skip": [1,]}','{"skip": 01}','{"skip": {"x":1,"x":2}}','{"wanted":1} {}','{"skip": "truncated','[trueX]'):
            with self.subTest(text=text),self.assertRaises(InputError):list(selected_json(io.StringIO(text),[('wanted',)],chunk_size=1))

    def test_selected_size_and_depth_are_bounded(self):
        with self.assertRaises(InputError):list(selected_json(io.StringIO('{"wanted":'+json.dumps('x'*200)+'}'),[('wanted',)],max_value=32))
        with self.assertRaises(InputError):list(selected_json(io.StringIO('[[[[0]]]]'),[],max_depth=2))
