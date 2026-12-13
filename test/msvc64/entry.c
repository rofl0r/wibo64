extern int main(void);
void __cdecl exit(int);

int _fltused = 0x9875;

const unsigned long _load_config_used[16] = { 0x40 };

void entry(void)
{
	exit(main());
}
